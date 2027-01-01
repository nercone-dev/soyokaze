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

    let result =
        tokio::time::timeout(std::time::Duration::from_secs(10), client.request(&mut connection, request)).await.expect("the request outlived its deadline");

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

/// Notes when it is dropped, which is how an attempt that lost the race is
/// seen to have been abandoned.
struct Abandoned(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Abandoned {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// RFC 8305 §5: attempts start one Connection Attempt Delay apart while none
/// has finished; the first to succeed wins, and the attempts still running
/// are cancelled (§5: "all other connection attempts are canceled").
#[tokio::test(start_paused = true)]
async fn attempts_are_staggered_by_the_delay_and_the_losers_cancelled() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let addresses = [v4(1), v4(2), v4(3), v4(4)];
    let begun = tokio::time::Instant::now();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let dropped = Arc::new(AtomicUsize::new(0));

    let winner = Client::race(
        &addresses,
        0.25,
        |address: std::net::SocketAddr| {
            let starts = starts.clone();
            let guard = Abandoned(dropped.clone());
            async move {
                let _guard = guard;
                starts.lock().unwrap().push((address.port(), begun.elapsed()));
                match address.port() {
                    // The third answers a second after it starts; the others
                    // never do.
                    3 => {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        Ok(3)
                    }
                    _ => std::future::pending().await,
                }
            }
        },
        || soyokaze::Error::Closed,
    )
    .await;

    assert_eq!(winner.expect("the third address must win"), 3);

    let starts = starts.lock().unwrap().clone();
    let millis: Vec<(u16, u128)> = starts.iter().map(|(port, at)| (*port, at.as_millis())).collect();
    assert_eq!(millis, [(1, 0), (2, 250), (3, 500), (4, 750)], "one attempt per delay, in order");
    assert_eq!(dropped.load(Ordering::SeqCst), 4, "every attempt is dropped once the race is won");
    assert_eq!(begun.elapsed().as_millis(), 1500, "the race ends when the winner answers");
}

/// RFC 8305 §5: a delay of zero leaves nothing to wait for, so every attempt
/// starts at once.
#[tokio::test(start_paused = true)]
async fn a_zero_delay_starts_every_attempt_at_once() {
    use std::sync::{Arc, Mutex};

    let addresses = [v4(1), v4(2), v4(3)];
    let begun = tokio::time::Instant::now();
    let starts = Arc::new(Mutex::new(Vec::new()));

    let winner = Client::race(
        &addresses,
        0.0,
        |address: std::net::SocketAddr| {
            let starts = starts.clone();
            async move {
                starts.lock().unwrap().push(begun.elapsed());
                tokio::time::sleep(std::time::Duration::from_secs(u64::from(address.port()))).await;
                Ok(address.port())
            }
        },
        || soyokaze::Error::Closed,
    )
    .await;

    assert_eq!(winner.expect("the quickest address must win"), 1);
    assert!(starts.lock().unwrap().iter().all(|at| at.is_zero()), "every attempt starts at once");
}

/// RFC 8305 §5: a failure starts the next attempt at once, and that one gets
/// a full delay of its own before the one after it starts.
#[tokio::test(start_paused = true)]
async fn a_failure_restarts_the_delay_for_the_next_attempt() {
    use std::sync::{Arc, Mutex};

    let addresses = [v4(1), v4(2), v4(3)];
    let begun = tokio::time::Instant::now();
    let starts = Arc::new(Mutex::new(Vec::new()));

    let winner = Client::race(
        &addresses,
        0.25,
        |address: std::net::SocketAddr| {
            let starts = starts.clone();
            async move {
                starts.lock().unwrap().push((address.port(), begun.elapsed().as_millis()));
                match address.port() {
                    1 => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        Err(soyokaze::Error::IO(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)))
                    }
                    3 => Ok(3),
                    _ => std::future::pending().await,
                }
            }
        },
        || soyokaze::Error::Closed,
    )
    .await;

    assert_eq!(winner.expect("the third address must win"), 3);
    assert_eq!(*starts.lock().unwrap(), [(1, 0), (2, 100), (3, 350)]);
}

/// When every attempt fails the last failure is what the caller sees, and an
/// empty list gives what the caller asked for.
#[tokio::test]
async fn a_race_every_attempt_loses_reports_the_last_failure() {
    let addresses = [v4(1), v4(2)];
    let failure = Client::race(
        &addresses,
        0.01,
        |address: std::net::SocketAddr| async move { Err::<(), _>(soyokaze::Error::Protocol(format!("{}", address.port()))) },
        || soyokaze::Error::Closed,
    )
    .await;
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

    let stream =
        tokio::time::timeout(std::time::Duration::from_secs(5), client.dial_tcp_to("localhost", &[blackhole, v4(port)])).await.expect("the dial stalled");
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

mod pooling_and_redirects {
    //! `Client::send` reusing connections (RFC 9112 §9.3, §9.3.1) and
    //! following redirects (RFC 9110 §15.4), against a scripted origin that
    //! counts the connections it accepts and records every request.

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use soyokaze::api::pool::PoolLimits;
    use soyokaze::{Body, BodyStream, Client, ClientConfig, Method, Request, Version};

    /// One request as the origin read it.
    #[derive(Debug, Clone)]
    struct Seen {
        connection: usize,
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Seen {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(field, _)| field.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
        }
    }

    /// What the origin does with a request: the response octets, and
    /// whether it closes the connection once they are written.
    type Script = Arc<dyn Fn(&Seen, u16) -> (Vec<u8>, bool) + Send + Sync>;

    struct Origin {
        port: u16,
        accepted: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl Origin {
        async fn start(script: Script) -> Self {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
            let port = listener.local_addr().expect("no address").port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (counter, log) = (accepted.clone(), seen.clone());

            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let connection = counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(Self::serve(stream, connection, port, script.clone(), log.clone()));
                }
            });

            Self { port, accepted, seen }
        }

        async fn serve(mut stream: tokio::net::TcpStream, connection: usize, port: u16, script: Script, log: Arc<Mutex<Vec<Seen>>>) {
            let mut buffer = Vec::new();

            loop {
                let end = loop {
                    if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                        break end;
                    }
                    let mut chunk = [0u8; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                };

                let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
                buffer.drain(..end + 4);

                let mut lines = head.split("\r\n");
                let mut start = lines.next().unwrap_or("").split(' ');
                let (method, target) = (start.next().unwrap_or("").to_owned(), start.next().unwrap_or("").to_owned());
                let headers: Vec<(String, String)> =
                    lines.filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned())).collect();

                let length = headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.parse::<usize>().ok())
                    .unwrap_or(0);
                while buffer.len() < length {
                    let mut chunk = [0u8; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                }
                let body: Vec<u8> = buffer.drain(..length).collect();

                let request = Seen { connection, method, target, headers, body };
                log.lock().expect("the log was poisoned").push(request.clone());

                let (answer, close) = script(&request, port);
                if stream.write_all(&answer).await.is_err() || close {
                    return;
                }
            }
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().expect("the log was poisoned").clone()
        }

        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{path}", self.port)
        }
    }

    fn ok(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    fn client(config: ClientConfig) -> Client {
        Client::new(ClientConfig { versions: vec![Version::V1_1], secure: false, ..config })
    }

    async fn text(client: &Client, request: Request) -> (u16, String) {
        let mut response = client.send(request).await.expect("the request failed");
        let text = response.text().await.expect("the body did not arrive");
        (response.status_code, text)
    }

    /// Waits for connections handed back from a task of their own.
    async fn idle(client: &Client, count: usize) {
        for _ in 0..200 {
            if client.pool.idle() >= count {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("{} connections idle, expected {count}", client.pool.idle());
    }

    #[test]
    fn pooling_is_on_and_redirects_off_by_default() {
        let config = ClientConfig::default();
        assert_eq!(config.pool, PoolLimits::default());
        assert!(config.pool.per_origin > 0 && config.pool.total >= config.pool.per_origin);
        assert!(config.pool.idle_timeout > 0.0, "an idle connection must not be kept forever by default");
        assert_eq!(config.max_redirects, 0, "a redirect is followed only when asked for");
    }

    /// RFC 9112 §9.3: an HTTP/1.1 connection persists unless either end says
    /// otherwise, so requests in turn to one origin share one.
    #[tokio::test(flavor = "multi_thread")]
    async fn requests_in_turn_share_one_connection() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = client(ClientConfig::default());

        for _ in 0..3 {
            assert_eq!(text(&client, Request::new(Method::GET, origin.url("/"))).await, (200, "hello".to_owned()));
        }

        assert_eq!(origin.accepted(), 1, "three requests in turn must reuse the first connection");
        assert!(origin.seen().iter().all(|seen| seen.connection == 0), "every request arrived on the first connection");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_of_zero_dials_for_every_request() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = client(ClientConfig { pool: PoolLimits { per_origin: 0, ..PoolLimits::default() }, ..ClientConfig::default() });

        for _ in 0..3 {
            text(&client, Request::new(Method::GET, origin.url("/"))).await;
        }

        assert_eq!(origin.accepted(), 3);
        assert_eq!(client.pool.idle(), 0);
    }

    /// RFC 9112 §9.6: `Connection: close` ends the connection after the
    /// response, so it is never reused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_the_server_closes_is_not_reused() {
        let origin = Origin::start(Arc::new(|_, _| (b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok".to_vec(), true))).await;
        let client = client(ClientConfig::default());

        for _ in 0..2 {
            text(&client, Request::new(Method::GET, origin.url("/"))).await;
        }

        assert_eq!(origin.accepted(), 2);
    }

    /// A body too long to arrive with its head holds the connection until it
    /// has been read; then the connection goes back and is reused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_goes_back_once_its_streamed_body_is_read() {
        let large = "x".repeat(256 * 1024);
        let answer = ok(&large);
        let origin = Origin::start(Arc::new(move |_, _| (answer.clone(), false))).await;
        let client = client(ClientConfig::default());

        let mut response = client.send(Request::new(Method::GET, origin.url("/"))).await.expect("the request failed");
        assert!(matches!(response.body, Some(Body::Stream(_))), "the body must stream for this test to mean anything");
        assert_eq!(client.pool.idle(), 0, "a connection whose body is still arriving is not idle");

        assert_eq!(response.bytes().await.expect("the body did not arrive").len(), large.len());
        idle(&client, 1).await;

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(origin.accepted(), 1);
    }

    /// An origin whose first connection answers a GET, then takes the next
    /// request and closes without answering it — what a server that timed
    /// the connection out just as the request arrived looks like.
    async fn dropping_the_second() -> Origin {
        Origin::start(Arc::new(|seen: &Seen, _| match seen.connection == 0 && seen.method != "GET" {
            true => (Vec::new(), true),
            false => (ok("answered"), false),
        }))
        .await
    }

    /// RFC 9112 §9.3.1: a request on a connection that closed before any
    /// response arrived may be sent again automatically only when its method
    /// is idempotent.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_idempotent_request_is_retried_when_its_pooled_connection_closes() {
        let origin = dropping_the_second().await;
        let client = client(ClientConfig::default());

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(
            text(&client, Request::new(Method::PUT, origin.url("/")).with_body("again")).await,
            (200, "answered".to_owned()),
            "an idempotent request must be retried on a fresh connection"
        );

        assert_eq!(origin.accepted(), 2);
        let puts: Vec<Seen> = origin.seen().into_iter().filter(|seen| seen.method == "PUT").collect();
        assert_eq!(puts.iter().map(|seen| seen.connection).collect::<Vec<_>>(), vec![0, 1], "sent once on the pooled connection and once on a fresh one");
        assert_eq!(puts[1].body, b"again", "the retry carried the whole body again");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_is_not_idempotent_is_not_retried() {
        let origin = dropping_the_second().await;
        let client = client(ClientConfig::default());

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        let posted = client.send(Request::new(Method::POST, origin.url("/")).with_body("once only")).await;

        assert!(posted.is_err(), "a POST must not be sent again on its own: {posted:?}");
        assert_eq!(origin.seen().iter().filter(|seen| seen.method == "POST").count(), 1, "the server may have acted on it, so it went out once");
        assert_eq!(origin.accepted(), 1);
    }

    /// A streamed body cannot be sent twice, so even an idempotent request
    /// carrying one is not retried.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_with_a_streamed_body_is_not_retried() {
        let origin = dropping_the_second().await;
        let client = client(ClientConfig::default());

        text(&client, Request::new(Method::GET, origin.url("/"))).await;

        let (sender, stream) = BodyStream::channel(1, Some(4));
        tokio::spawn(async move {
            let _ = sender.send(&b"data"[..]).await;
        });

        let put = client.send(Request::new(Method::PUT, origin.url("/")).with_body(Body::Stream(stream))).await;
        assert!(put.is_err(), "a streamed body cannot be sent again: {put:?}");
        assert_eq!(origin.accepted(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_idle_connection_is_closed_after_the_idle_timeout() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = client(ClientConfig { pool: PoolLimits { idle_timeout: 0.1, ..PoolLimits::default() }, ..ClientConfig::default() });

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(client.pool.idle(), 1);

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert_eq!(client.pool.idle(), 0, "the connection outlived its idle timeout");

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(origin.accepted(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_pool_keeps_no_more_than_its_caps() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = Arc::new(client(ClientConfig { pool: PoolLimits { per_origin: 2, ..PoolLimits::default() }, ..ClientConfig::default() }));

        let requests: Vec<_> = (0..5)
            .map(|_| {
                let (client, url) = (client.clone(), origin.url("/"));
                tokio::spawn(async move { text(&client, Request::new(Method::GET, url)).await })
            })
            .collect();
        for request in requests {
            request.await.expect("a request panicked");
        }

        assert!(client.pool.idle() <= 2, "{} idle for one origin past a cap of 2", client.pool.idle());

        let other = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let narrow = client_with_total(1);
        text(&narrow, Request::new(Method::GET, origin.url("/"))).await;
        text(&narrow, Request::new(Method::GET, other.url("/"))).await;
        assert_eq!(narrow.pool.idle(), 1, "past the total cap the oldest connection is closed");
    }

    fn client_with_total(total: usize) -> Client {
        client(ClientConfig { pool: PoolLimits { total, ..PoolLimits::default() }, ..ClientConfig::default() })
    }

    /// An origin that answers one request per connection without closing
    /// it, then — once the connection has sat idle for 100 ms — writes
    /// `parting` (if any) and closes, as servers with short keep-alive
    /// timeouts do.
    async fn impatient(parting: &'static [u8]) -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        let read = match tokio::time::timeout(std::time::Duration::from_millis(100), stream.read(&mut chunk)).await {
                            Ok(Ok(0)) | Ok(Err(_)) => return,
                            Ok(Ok(read)) => read,
                            Err(_) => {
                                let _ = stream.write_all(parting).await;
                                return;
                            }
                        };
                        buffer.extend_from_slice(&chunk[..read]);
                        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
                            let length = head
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|value| value.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if buffer.len() >= end + 4 + length {
                                buffer.drain(..end + 4 + length);
                                let _ = stream.write_all(&ok("fresh")).await;
                            }
                        }
                    }
                });
            }
        });

        (port, accepted)
    }

    /// A pooled connection the server has closed is not lent out: even a
    /// request that could not be retried — a POST — gets a fresh one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_the_server_closed_while_idle_is_not_lent_out() {
        let (port, accepted) = impatient(b"").await;
        let client = client(ClientConfig::default());
        let url = format!("http://127.0.0.1:{port}/");

        assert_eq!(text(&client, Request::new(Method::GET, url.clone())).await, (200, "fresh".to_owned()));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let posted = text(&client, Request::new(Method::POST, url).with_body("once")).await;
        assert_eq!(posted, (200, "fresh".to_owned()), "a POST must not fail on a connection the server closed while it sat idle");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    /// What a server writes to an idle connection answers nothing the
    /// client sent, and must never be taken for the answer to the next
    /// request.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_a_server_wrote_to_an_idle_connection_is_not_an_answer() {
        let (port, accepted) = impatient(b"HTTP/1.1 408 Request Timeout\r\nconnection: close\r\ncontent-length: 0\r\n\r\n").await;
        let client = client(ClientConfig::default());
        let url = format!("http://127.0.0.1:{port}/");

        text(&client, Request::new(Method::GET, url.clone())).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        assert_eq!(
            text(&client, Request::new(Method::POST, url).with_body("data")).await,
            (200, "fresh".to_owned()),
            "a 408 written to an idle connection must not answer the next request"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    /// A body file that cannot be opened is that request's failure, not a
    /// sign that the pooled connection went stale.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_file_that_cannot_be_opened_leaves_the_pooled_connection_alone() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = client(ClientConfig::default());

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        let missing = client.send(Request::new(Method::PUT, origin.url("/")).with_body(Body::File("/nonexistent/soyokaze/file".into()))).await;
        assert!(matches!(missing, Err(soyokaze::Error::IO(_))), "{missing:?}");
        assert_eq!(client.pool.idle(), 1, "the pooled connection was not touched");

        text(&client, Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(origin.accepted(), 1);
    }

    /// Clearing the pool closes what it held and starts no second sweeper.
    #[tokio::test(flavor = "multi_thread")]
    async fn clearing_the_pool_closes_its_connections() {
        let origin = Origin::start(Arc::new(|_, _| (ok("hello"), false))).await;
        let client = client(ClientConfig::default());

        for _ in 0..3 {
            text(&client, Request::new(Method::GET, origin.url("/"))).await;
            assert_eq!(client.pool.idle(), 1);
            client.pool.clear();
            assert_eq!(client.pool.idle(), 0);
        }

        assert_eq!(origin.accepted(), 3, "every request after a clear dials again");
    }

    /// A redirect is returned as it came unless following was asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn redirects_are_returned_unless_asked_for() {
        let origin = Origin::start(Arc::new(|seen: &Seen, _| match seen.target.as_str() {
            "/old" => (b"HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
            _ => (ok("new"), false),
        }))
        .await;

        let response = client(ClientConfig::default()).send(Request::new(Method::GET, origin.url("/old"))).await.expect("the request failed");
        assert_eq!(response.status_code, 302);
        assert_eq!(response.headers.get("location"), Some("/new"));

        let following = client(ClientConfig { max_redirects: 5, ..ClientConfig::default() });
        assert_eq!(text(&following, Request::new(Method::GET, origin.url("/old"))).await, (200, "new".to_owned()));
    }

    /// RFC 9110 §15.4.4: a 303 is followed with GET (HEAD stays HEAD), and
    /// §15.4.2–3 allow a POST answered 301 or 302 to become a GET; the
    /// content goes with the method (§15.4 item 5). §15.4.8–9: a 307 or 308
    /// keeps the method and content.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_rewrites_the_method_as_its_status_says() {
        let origin = Origin::start(Arc::new(|seen: &Seen, _| {
            let status = seen.target.trim_start_matches('/');
            match status {
                "301" | "302" | "303" | "307" | "308" => {
                    (format!("HTTP/1.1 {status} Moved\r\nlocation: /landed\r\ncontent-length: 0\r\n\r\n").into_bytes(), false)
                }
                // RFC 9110 §9.3.2: a response to HEAD carries no content.
                _ if seen.method == "HEAD" => (b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
                _ => (ok(&seen.method), false),
            }
        }))
        .await;
        let following = client(ClientConfig { max_redirects: 1, ..ClientConfig::default() });
        let propfind: Method = "PROPFIND".parse().expect("PROPFIND is a token");

        let cases = [
            (Method::POST, "301", "GET"),
            (Method::POST, "302", "GET"),
            (Method::POST, "303", "GET"),
            (Method::PUT, "303", "GET"),
            (Method::HEAD, "303", "HEAD"),
            (Method::POST, "307", "POST"),
            (Method::POST, "308", "POST"),
            (Method::PUT, "301", "PUT"),
            (Method::DELETE, "302", "DELETE"),
            // An extension method is rewritten only by a 303 (§15.4.4); the
            // POST-only allowance of §15.4.2–3 does not reach it.
            (propfind, "301", "PROPFIND"),
            (propfind, "302", "PROPFIND"),
            (propfind, "303", "GET"),
            (propfind, "307", "PROPFIND"),
            (propfind, "308", "PROPFIND"),
        ];

        for (method, status, expected) in cases {
            let request = Request::new(method, origin.url(&format!("/{status}"))).with_header("content-type", "text/plain").with_body("payload");
            let response = following.send(request).await.expect("the request failed");
            assert_eq!(response.status_code, 200, "{method} answered {status} was not followed");

            let landed = origin.seen().into_iter().rev().find(|seen| seen.target == "/landed").expect("the redirect was not followed");
            assert_eq!(landed.method, expected, "{method} answered {status}");

            if expected == method.as_str() {
                assert_eq!(landed.body, b"payload", "{method} answered {status} must carry its content again");
                assert_eq!(landed.header("content-type"), Some("text/plain"));
            } else {
                assert!(landed.body.is_empty(), "{method} answered {status} became {expected} and must drop its content");
                assert_eq!(landed.header("content-type"), None, "content fields go with the content");
            }
        }
    }

    /// RFC 9110 §15.4 item 3: credentials meant for one origin are not sent
    /// on to another; within one origin they are kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_are_kept_within_an_origin_and_dropped_across() {
        let elsewhere = Origin::start(Arc::new(|_, _| (ok("elsewhere"), false))).await;
        let away = elsewhere.url("/landed");
        let origin = Origin::start(Arc::new(move |seen: &Seen, _| match seen.target.as_str() {
            "/same" => (b"HTTP/1.1 307 Temporary Redirect\r\nlocation: /landed\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
            "/away" => (format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: {away}\r\ncontent-length: 0\r\n\r\n").into_bytes(), false),
            _ => (ok("here"), false),
        }))
        .await;
        let following = client(ClientConfig { max_redirects: 2, cookies: false, ..ClientConfig::default() });
        let request = |path: &str| {
            Request::new(Method::GET, origin.url(path))
                .with_header("authorization", "Bearer secret")
                .with_header("cookie", "session=1")
                .with_header("accept", "text/plain")
        };

        assert_eq!(text(&following, request("/same")).await, (200, "here".to_owned()));
        let landed = origin.seen().into_iter().find(|seen| seen.target == "/landed").expect("the redirect was not followed");
        assert_eq!(landed.header("authorization"), Some("Bearer secret"), "the same origin keeps the credentials");
        assert_eq!(landed.header("cookie"), Some("session=1"));

        assert_eq!(text(&following, request("/away")).await, (200, "elsewhere".to_owned()));
        let landed = elsewhere.seen().into_iter().next().expect("the redirect was not followed");
        assert_eq!(landed.header("authorization"), None, "credentials must not follow a redirect to another origin");
        assert_eq!(landed.header("cookie"), None);
        assert_eq!(landed.header("accept"), Some("text/plain"), "other fields go on as they were");
        assert_eq!(landed.header("host"), Some(format!("127.0.0.1:{}", elsewhere.port).as_str()), "Host names where the request now goes");
    }

    /// Past `max_redirects` the last redirect is returned rather than an
    /// error, so a loop ends; a redirect that cannot be followed — to a
    /// scheme this client does not dial, or one whose streamed body cannot
    /// be sent again — is returned too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_that_cannot_be_followed_is_returned() {
        let origin = Origin::start(Arc::new(|seen: &Seen, _| match seen.target.as_str() {
            "/loop" => (b"HTTP/1.1 302 Found\r\nlocation: /loop\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
            "/ftp" => (b"HTTP/1.1 302 Found\r\nlocation: ftp://127.0.0.1/file\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
            "/keep" => (b"HTTP/1.1 307 Temporary Redirect\r\nlocation: /landed\r\ncontent-length: 0\r\n\r\n".to_vec(), false),
            _ => (ok("landed"), false),
        }))
        .await;
        let following = client(ClientConfig { max_redirects: 3, ..ClientConfig::default() });

        let looped = following.send(Request::new(Method::GET, origin.url("/loop"))).await.expect("the request failed");
        assert_eq!(looped.status_code, 302);
        assert_eq!(origin.seen().iter().filter(|seen| seen.target == "/loop").count(), 4, "the first request and three redirects");

        let ftp = following.send(Request::new(Method::GET, origin.url("/ftp"))).await.expect("the request failed");
        assert_eq!(ftp.status_code, 302);

        let (sender, stream) = BodyStream::channel(1, Some(4));
        tokio::spawn(async move {
            let _ = sender.send(&b"data"[..]).await;
        });
        let kept = following.send(Request::new(Method::PUT, origin.url("/keep")).with_body(Body::Stream(stream))).await.expect("the request failed");
        assert_eq!(kept.status_code, 307, "a streamed body cannot be sent to where a 307 points");
    }

    /// The verbs hand back a builder: what it adds to the request arrives,
    /// query parameters encoded as application/x-www-form-urlencoded (WHATWG
    /// URL §5.2) after any query the URL already had.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_builder_adds_fields_parameters_and_a_body() {
        let origin = Origin::start(Arc::new(|_, _| (ok("done"), false))).await;
        let client = client(ClientConfig::default());

        let mut response =
            client.post(&origin.url("/search?page=2"), "payload").header("x-probe", "value").params(&[("q", "a b&c")]).await.expect("the request failed");
        assert_eq!(response.text().await.expect("no body"), "done");

        let seen = origin.seen();
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].target, "/search?page=2&q=a+b%26c");
        assert_eq!(seen[0].header("x-probe"), Some("value"));
        assert_eq!(seen[0].body, b"payload");

        let built = client.get("http://example.test/").params(&[("k", "v")]).timeout(1.0).total_timeout(2.0);
        assert_eq!(built.request().target, "http://example.test/?k=v");
        assert_eq!(built.options(), soyokaze::RequestOptions { timeout: Some(1.0), total_timeout: Some(2.0) });
    }

    /// A per-request timeout overrides the client's for that one request.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_timeout_overrides_the_clients() {
        let origin = Origin::start(Arc::new(|_, _| (Vec::new(), false))).await;
        let client = client(ClientConfig { request_timeout: 60.0, ..ClientConfig::default() });

        let result = tokio::time::timeout(std::time::Duration::from_secs(10), client.get(&origin.url("/")).timeout(0.3))
            .await
            .expect("the request outlived its own timeout");
        assert!(matches!(result, Err(soyokaze::Error::Timeout(_))), "{result:?}");
    }

    /// The total timeout bounds the request up to the last octet of its
    /// body: a body that stops arriving fails to read once it has passed,
    /// even though the head came in time.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_total_timeout_covers_the_body() {
        let origin = Origin::start(Arc::new(|_, _| (b"HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\nab".to_vec(), false))).await;
        let client = client(ClientConfig::default());

        let started = std::time::Instant::now();
        let mut response = client.get(&origin.url("/")).total_timeout(0.5).await.expect("the head came in time");
        let read = tokio::time::timeout(std::time::Duration::from_secs(10), response.bytes()).await.expect("the body outlived the total timeout");
        assert!(matches!(read, Err(soyokaze::Error::Timeout(_))), "{read:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));

        let configured = super::plaintext(ClientConfig { total_timeout: 0.5, ..ClientConfig::default() });
        let mut response = configured.get(&origin.url("/")).await.expect("the head came in time");
        let read = tokio::time::timeout(std::time::Duration::from_secs(10), response.bytes()).await.expect("the body outlived the configured total timeout");
        assert!(matches!(read, Err(soyokaze::Error::Timeout(_))), "{read:?}");
    }

    /// A body that arrives in time is unaffected by the total timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_within_the_total_timeout_reads_in_full() {
        let origin = Origin::start(Arc::new(|_, _| (ok("complete"), false))).await;
        let client = client(ClientConfig::default());

        let mut response = client.get(&origin.url("/")).total_timeout(10.0).await.expect("the request failed");
        assert_eq!(response.text().await.expect("the body was cut short"), "complete");
    }

    #[test]
    fn there_is_no_total_timeout_by_default() {
        assert_eq!(ClientConfig::default().total_timeout, 0.0);
        assert_eq!(soyokaze::RequestOptions::default(), soyokaze::RequestOptions { timeout: None, total_timeout: None });
    }

    /// `chunk` hands the body over a piece at a time, in order, and then
    /// `None`.
    #[tokio::test(flavor = "multi_thread")]
    async fn chunk_reads_a_body_in_order_to_its_end() {
        let large = "0123456789".repeat(40_000);
        let answer = ok(&large);
        let origin = Origin::start(Arc::new(move |_, _| (answer.clone(), false))).await;
        let client = client(ClientConfig::default());

        let mut response = client.get(&origin.url("/")).await.expect("the request failed");
        let mut read = Vec::new();
        while let Some(piece) = response.chunk().await.expect("a piece failed") {
            read.extend_from_slice(&piece);
        }
        assert_eq!(read, large.as_bytes());
        assert!(response.chunk().await.expect("the end repeats").is_none());
    }
}
