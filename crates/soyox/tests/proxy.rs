//! Reverse proxying: the fields a gateway owes the messages it forwards,
//! streaming, failures, retries and WebSocket tunnels.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use soyokaze::websocket::{Opcode, WebSocketLimits};
use soyokaze::{Handler, Method, Request, Response, ServerHandle, WebSocketConnection};
use support::Harness;
use tokio::io::AsyncReadExt;

/// A gateway on "web" proxying `/` to the servers `urls`, with `route` and
/// `upstream` extra keys.
fn gateway(urls: &[String], upstream: &str, route: &str, global: &str) -> String {
    let servers: String = urls.iter().map(|url| format!("[[upstream.server]]\nurl = \"{url}\"\n")).collect();
    format!(
        "[global]\n{global}\n[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[upstream]]\nname = \"app\"\n{upstream}\n{servers}\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\n[server.route.proxy]\nupstream = \"app\"\n{route}\n"
    )
}

fn origin_url(handle: &ServerHandle) -> String {
    format!("http://{}", handle.address().expect("address"))
}

/// The echoed field lines of an echo origin's answer.
fn field<'a>(echo: &'a str, name: &str) -> Vec<&'a str> {
    echo.lines().filter_map(|line| line.strip_prefix(&format!("{name}: "))).collect()
}

#[test]
fn hop_by_hop_fields_are_not_forwarded() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/hop"))
            .with_header("connection", "x-private, keep-alive")
            .with_header("x-private", "1")
            .with_header("keep-alive", "timeout=5")
            .with_header("proxy-authorization", "Basic Zm9vOmJhcg==")
            .with_header("x-public", "2");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        // RFC 9110 §7.6.1: the connection options and the fields they name.
        assert!(field(&echo, "x-private").is_empty(), "{echo}");
        assert!(field(&echo, "keep-alive").is_empty(), "{echo}");
        assert!(field(&echo, "proxy-authorization").is_empty(), "{echo}");
        assert!(!field(&echo, "connection").iter().any(|value| value.contains("x-private")), "{echo}");
        assert_eq!(field(&echo, "x-public"), ["2"]);
        assert!(echo.starts_with("GET /hop\n"));
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn hop_by_hop_fields_are_removed_from_responses() {
    Harness::run(async {
        let origin = Harness::origin(|_request: Request| async {
            Response::new(200).with_header("connection", "x-hop").with_header("x-hop", "1").with_header("keep-alive", "timeout=9").with_header("x-end", "2").with_body("ok")
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert!(response.headers.get("x-hop").is_none());
        assert!(response.headers.get("keep-alive").is_none());
        assert_eq!(response.headers.get("x-end"), Some("2"));
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn forwarding_fields_from_untrusted_clients_are_replaced() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/")).with_header("x-forwarded-for", "6.6.6.6").with_header("forwarded", "for=6.6.6.6").with_header("host", "site.test");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        assert_eq!(field(&echo, "x-forwarded-for"), ["127.0.0.1"]);
        assert_eq!(field(&echo, "x-forwarded-proto"), ["http"]);
        assert_eq!(field(&echo, "x-forwarded-host"), ["site.test"]);
        assert!(field(&echo, "forwarded").is_empty(), "a field nobody vouches for is not passed on");
        assert_eq!(field(&echo, "host"), ["site.test"], "Host is kept by default");
        // RFC 9110 §7.6.3: a gateway sends Via on inbound requests.
        assert_eq!(field(&echo, "via"), ["1.1 soyox"]);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn forwarding_fields_from_trusted_proxies_are_extended() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "forwarded = \"both\"", "trusted_proxies = [\"127.0.0.1\"]")).await;
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/")).with_header("x-forwarded-for", "203.0.113.7").with_header("forwarded", "for=203.0.113.7;proto=https").with_header("host", "site.test");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        assert_eq!(field(&echo, "x-forwarded-for"), ["203.0.113.7, 127.0.0.1"]);
        // RFC 7239 §4: each hop appends its element.
        assert_eq!(field(&echo, "forwarded"), ["for=203.0.113.7;proto=https, for=127.0.0.1;proto=http;host=site.test"]);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn forwarded_element_quotes_what_is_not_a_token() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "forwarded = \"forwarded\"\npreserve_host = false\nvia = false", "")).await;
        let address = soyox.addresses("web")[0];
        let echo = Harness::text(Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response")).await;
        // RFC 7239 §4: "host:port" is not a token, so it is quoted.
        assert_eq!(field(&echo, "forwarded"), [format!("for=127.0.0.1;proto=http;host=\"{address}\"").as_str()]);
        assert_eq!(field(&echo, "host"), [origin.address().expect("address").to_string().as_str()], "the upstream's own authority");
        assert!(field(&echo, "via").is_empty());
        assert!(field(&echo, "x-forwarded-for").is_empty());
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn strip_prefix_rewrites_the_target() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/api/\"\n[server.route.proxy]\nupstream = \"app\"\nstrip_prefix = true\n",
            origin_url(&origin)
        );
        let soyox = Harness::start(&text).await;
        let echo = Harness::text(Harness::client().get(&Harness::url(&soyox, "web", "/api/v1/items?q=a%20b")).await.expect("response")).await;
        assert!(echo.starts_with("GET /v1/items?q=a%20b\n"), "{echo}");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn bodies_stream_both_ways() {
    Harness::run(async {
        let origin = Harness::origin(|request: Request| async move {
            if request.method == Method::POST {
                let mut request = request;
                let body = request.bytes().await.unwrap_or_default();
                let sum: u64 = body.iter().map(|&octet| u64::from(octet)).sum();
                return soyokaze::PlainTextResponse::new(format!("{} {sum}", body.len()));
            }
            Response::new(200).with_body(vec![7u8; 8 << 20])
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "[global.limits]\nmax_message_body_size = \"16MiB\"")).await;
        let mut download = Harness::client().get(&Harness::url(&soyox, "web", "/big")).await.expect("response");
        assert_eq!(download.bytes().await.expect("body").len(), 8 << 20);

        let upload = vec![3u8; 6 << 20];
        let echoed = Harness::client().post(&Harness::url(&soyox, "web", "/up"), upload.clone()).await.expect("response");
        assert_eq!(Harness::text(echoed).await, format!("{} {}", 6 << 20, 3u64 * (6 << 20)));
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn an_unreachable_upstream_is_502() {
    Harness::run(async {
        let soyox = Harness::start(&gateway(&[format!("http://127.0.0.1:{}", Harness::closed_port())], "retries = 0", "", "")).await;
        let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        // RFC 9110 §15.6.3.
        assert_eq!(response.status_code, 502);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn a_slow_upstream_is_504() {
    Harness::run(async {
        let origin = Harness::origin(|_request: Request| async {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            Response::new(200)
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "timeouts = { response = \"300ms\" }", "")).await;
        let started = std::time::Instant::now();
        let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        // RFC 9110 §15.6.5.
        assert_eq!(response.status_code, 504);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        soyox.shutdown(Some(0.1)).await;
        origin.close(Some(0.1)).await;
    });
}

/// A server that accepts connections, reads what is sent, and closes
/// without answering; counts connections.
async fn dropper() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            drop(stream);
        }
    });
    (format!("http://{address}"), count)
}

/// An origin that counts the requests it answers.
async fn counting() -> (ServerHandle, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    let handle = Harness::origin(move |_request: Request| {
        let counted = Arc::clone(&counted);
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            soyokaze::PlainTextResponse::new("answered")
        }
    })
    .await;
    (handle, count)
}

#[test]
fn a_request_nothing_was_sent_for_is_retried_whatever_its_method() {
    Harness::run(async {
        let (origin, answered) = counting().await;
        let closed = format!("http://127.0.0.1:{}", Harness::closed_port());
        let soyox = Harness::start(&gateway(&[closed, origin_url(&origin)], "retries = 1", "", "")).await;
        let response = Harness::client().post(&Harness::url(&soyox, "web", "/"), "data").await.expect("response");
        assert_eq!(response.status_code, 200);
        assert_eq!(answered.load(Ordering::SeqCst), 1);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn only_idempotent_requests_are_retried_after_sending() {
    Harness::run(async {
        let (dropping, dropped) = dropper().await;
        let (origin, answered) = counting().await;
        let soyox = Harness::start(&gateway(&[dropping, origin_url(&origin)], "retries = 1\nmax_fails = 0", "", "")).await;

        // RFC 9110 §9.2.2: POST is not idempotent, so it is not sent again.
        let response = Harness::client().post(&Harness::url(&soyox, "web", "/"), "data").await.expect("response");
        assert_eq!(response.status_code, 502);
        assert_eq!(answered.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        // GET is, and its body (none) can be sent again.
        let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert_eq!(response.status_code, 200);
        assert_eq!(answered.load(Ordering::SeqCst), 1);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn failing_servers_are_taken_out_of_rotation() {
    Harness::run(async {
        let (dropping, dropped) = dropper().await;
        let (origin, answered) = counting().await;
        let soyox = Harness::start(&gateway(&[dropping, origin_url(&origin)], "retries = 1\nmax_fails = 1\nfail_timeout = \"60s\"", "", "")).await;
        for _ in 0..6 {
            let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
            assert_eq!(response.status_code, 200);
        }
        assert_eq!(dropped.load(Ordering::SeqCst), 1, "after one failure the server is skipped");
        assert_eq!(answered.load(Ordering::SeqCst), 6);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn weighted_round_robin() {
    Harness::run(async {
        let (first, first_count) = counting().await;
        let (second, second_count) = counting().await;
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"{}\"\nweight = 3\n[[upstream.server]]\nurl = \"{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nproxy = {{ upstream = \"app\" }}\n",
            origin_url(&first),
            origin_url(&second)
        );
        let soyox = Harness::start(&text).await;
        for _ in 0..8 {
            Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        }
        assert_eq!((first_count.load(Ordering::SeqCst), second_count.load(Ordering::SeqCst)), (6, 2));
        soyox.shutdown(Some(1.0)).await;
    });
}

/// An origin that echoes WebSocket messages.
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_websocket(&self, _request: &Request) -> bool {
        true
    }

    fn websocket_limits(&self) -> WebSocketLimits {
        WebSocketLimits { origins: None, ..WebSocketLimits::default() }
    }

    async fn on_websocket(&self, websocket: WebSocketConnection, _request: Request) {
        let mut websocket = websocket;
        while let Ok((opcode, payload)) = websocket.receive_message().await {
            if websocket.send_message(opcode, payload).await.is_err() {
                break;
            }
        }
    }
}

#[test]
fn websockets_are_tunnelled() {
    Harness::run_local(async {
        let origin = Harness::origin(Echo).await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let address = soyox.addresses("web")[0];
        let mut socket = Harness::client().websocket(&format!("ws://{address}/chat")).await.expect("the handshake goes through");
        socket.send_message(Opcode::Text, "hello").await.expect("send");
        let (opcode, payload) = socket.receive_message().await.expect("echo");
        assert_eq!(opcode, Opcode::Text);
        assert_eq!(payload.as_ref(), b"hello");
        soyox.shutdown(Some(0.5)).await;
        origin.close(Some(0.5)).await;
    });
}

#[test]
fn websockets_over_http2_are_tunnelled_to_http1() {
    Harness::run_local(async {
        let origin = Harness::origin(Echo).await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let address = soyox.addresses("web")[0];
        let client = soyokaze::Client::new(soyokaze::ClientConfig { versions: vec![soyokaze::Version::V2_0], ..soyokaze::ClientConfig::default() });
        let mut socket = client.websocket(&format!("ws://{address}/chat")).await.expect("RFC 8441 handshake goes through");
        socket.send_message(Opcode::Binary, vec![1u8, 2, 3]).await.expect("send");
        let (_, payload) = socket.receive_message().await.expect("echo");
        assert_eq!(payload.as_ref(), [1, 2, 3]);
        soyox.shutdown(Some(0.5)).await;
        origin.close(Some(0.5)).await;
    });
}

#[test]
fn unix_socket_listeners_and_upstreams() {
    Harness::run(async {
        let directory = Harness::directory("unix");
        let origin_socket = directory.join("origin.sock");
        let front_socket = directory.join("front.sock");
        let origin = soyokaze::Server::default().serve(|_request: Request| async { soyokaze::PlainTextResponse::new("over a socket") }, &[soyokaze::Port::UDS(origin_socket.display().to_string())]).await.expect("origin");
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[listener]]\nname = \"local\"\nprotocol = \"http\"\nunix = \"{}\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"http://app.internal\"\nunix = \"{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nproxy = {{ upstream = \"app\" }}\n",
            front_socket.display(),
            origin_socket.display()
        );
        let soyox = Harness::start(&text).await;
        let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert_eq!(Harness::text(response).await, "over a socket");

        let mut sockets = std::collections::HashMap::new();
        sockets.insert("http://front.test".to_owned(), front_socket.clone());
        let client = soyokaze::Client::new(soyokaze::ClientConfig { unix_sockets: sockets, ..soyokaze::ClientConfig::default() });
        let response = client.get("http://front.test/").await.expect("response over the listener's socket");
        assert_eq!(Harness::text(response).await, "over a socket");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn active_health_checks_take_failing_servers_out() {
    Harness::run(async {
        let sick = Harness::origin(|_request: Request| async { Response::new(500) }).await;
        let (healthy, answered) = counting().await;
        let soyox = Harness::start(&gateway(&[origin_url(&sick), origin_url(&healthy)], "retries = 0\n[upstream.health]\npath = \"/health\"\ninterval = \"50ms\"\ntimeout = \"1s\"", "", "")).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        for _ in 0..4 {
            let response = Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
            assert_eq!(response.status_code, 200);
        }
        assert!(answered.load(Ordering::SeqCst) >= 4);
        soyox.shutdown(Some(1.0)).await;
        sick.close(Some(1.0)).await;
        healthy.close(Some(1.0)).await;
    });
}

#[test]
fn doubled_slashes_cannot_slip_past_a_route() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/admin/\"\nrespond = {{ status = 403 }}\n[[server.route]]\nprefix = \"/\"\nproxy = {{ upstream = \"app\" }}\n",
            origin_url(&origin)
        );
        let soyox = Harness::start(&text).await;
        assert_eq!(Harness::client().get(&Harness::url(&soyox, "web", "//admin/x")).await.expect("response").status_code, 403);
        let echo = Harness::text(Harness::client().get(&Harness::url(&soyox, "web", "/a//b/./c?q")).await.expect("response")).await;
        assert!(echo.starts_with("GET /a/b/c?q\n"), "the upstream sees the path routes matched: {echo}");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn trace_is_refused_and_max_forwards_zero_is_answered_here() {
    Harness::run(async {
        let (origin, answered) = counting().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        let url = Harness::url(&soyox, "web", "/");
        let trace = Harness::client().send(Request::new(Method::TRACE, url.as_str())).await.expect("response");
        assert_eq!(trace.status_code, 405);
        // RFC 9110 §7.6.2.
        let options = Harness::client().send(Request::new(Method::OPTIONS, url.as_str()).with_header("max-forwards", "0")).await.expect("response");
        assert!(options.status_code < 300);
        assert_eq!(answered.load(Ordering::SeqCst), 0);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn interim_responses_are_forwarded_as_they_arrive() {
    Harness::run(async {
        for version in ["http/1.1", "h2"] {
            let release = Arc::new(tokio::sync::Notify::new());
            let held = Arc::clone(&release);
            let origin = Harness::origin(move |request: Request| {
                let held = Arc::clone(&held);
                async move {
                    let hint = Response::new(103).with_header("link", "</style.css>; rel=preload; as=style");
                    let _ = request.send_interim(hint).await;
                    held.notified().await;
                    soyokaze::PlainTextResponse::new("final")
                }
            })
            .await;
            let soyox = Harness::start(&gateway(&[origin_url(&origin)], &format!("version = \"{version}\""), "", "")).await;

            // RFC 9110 §15.2: a proxy MUST forward 1xx responses; RFC 8297
            // §2: a hint helps only if it arrives before the final response,
            // which the origin holds back until the client has the hint.
            let (seen, mut hints) = tokio::sync::mpsc::unbounded_channel();
            let mut request = Request::new(Method::GET, Harness::url(&soyox, "web", "/"));
            request.interim = Some(soyokaze::Interim::hook(move |response| {
                let _ = seen.send(response);
            }));
            let sending = tokio::spawn(async move { Harness::client().send(request).await });
            let hint = tokio::time::timeout(std::time::Duration::from_secs(5), hints.recv()).await.unwrap_or_else(|_| panic!("{version}: the hint did not come ahead of the final response")).expect("hook");
            assert_eq!(hint.status_code, 103, "{version}");
            assert_eq!(hint.headers.get("link"), Some("</style.css>; rel=preload; as=style"), "{version}");
            release.notify_one();
            let response = sending.await.expect("task").expect("response");
            assert_eq!(response.informational.iter().map(|interim| interim.status_code).collect::<Vec<_>>(), [103], "{version}: passed on once");
            assert_eq!(Harness::text(response).await, "final");

            // RFC 9110 §15.2: never to an HTTP/1.0 client.
            let address = soyox.addresses("web")[0];
            let mut stream = tokio::net::TcpStream::connect(address).await.expect("connect");
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"GET / HTTP/1.0\r\nHost: x\r\n\r\n").await.expect("write");
            release.notify_one();
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            let answer = String::from_utf8_lossy(&answer);
            assert!(answer.starts_with("HTTP/1.0 200") || answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert!(!answer.contains(" 103 "), "{answer}");
            soyox.shutdown(Some(1.0)).await;
            origin.close(Some(1.0)).await;
        }
    });
}

/// Reads a body to its end, keeping the trailer section it ends with.
async fn drain(body: &mut Option<soyokaze::Body>, trailers: &mut Option<soyokaze::Headers>) -> Vec<u8> {
    let mut read = Vec::new();
    while let Some(piece) = soyokaze::Body::next_piece(body, trailers).await.expect("the body failed") {
        read.extend_from_slice(&piece);
    }
    read
}

#[test]
fn trailer_sections_are_forwarded_both_ways() {
    Harness::run(async {
        for version in ["http/1.1", "h2"] {
            // Answers with what it received: the body, a line for each
            // trailer field, and a trailer section of its own at the end of
            // a streamed body.
            let origin = Harness::origin(|mut request: Request| async move {
                let body = drain(&mut request.body, &mut request.trailers).await;
                let mut text = String::from_utf8_lossy(&body).into_owned();
                for field in request.trailers.iter().flat_map(soyokaze::Headers::fields) {
                    text.push_str(&format!("|{}={}", field.name, String::from_utf8_lossy(field.value.as_bytes())));
                }
                text.push_str(&format!("|te={}", request.headers.get("te").unwrap_or("")));
                let (sender, stream) = soyokaze::BodyStream::channel(2, None);
                tokio::spawn(async move {
                    let _ = sender.send(text).await;
                    let _ = sender.set_trailers(soyokaze::Headers::from_iter([("grpc-status", "0")]));
                });
                let mut response = Response::new(200).with_header("trailer", "grpc-status");
                response.body = Some(soyokaze::Body::Stream(stream));
                response
            })
            .await;
            let soyox = Harness::start(&gateway(&[origin_url(&origin)], &format!("version = \"{version}\""), "", "")).await;

            // RFC 9110 §6.5: a trailer section travels after the content, and
            // a proxy streaming the content passes it on at the end;
            // RFC 9110 §10.1.4: TE: trailers says the client takes one.
            let (sender, stream) = soyokaze::BodyStream::channel(2, None);
            tokio::spawn(async move {
                let _ = sender.send("request").await;
                let _ = sender.set_trailers(soyokaze::Headers::from_iter([("x-checksum", "abc")]));
            });
            let mut request = Request::new(Method::POST, Harness::url(&soyox, "web", "/")).with_header("te", "trailers");
            request.body = Some(soyokaze::Body::Stream(stream));
            let mut response = Harness::client().send(request).await.expect("response");
            assert_eq!(response.headers.get("trailer"), Some("grpc-status"), "{version}: RFC 9110 §6.6.2: Trailer is end to end");
            let body = String::from_utf8_lossy(&drain(&mut response.body, &mut response.trailers).await).into_owned();
            assert_eq!(body, "request|x-checksum=abc|te=trailers", "{version}");
            assert_eq!(response.trailers.as_ref().and_then(|trailers| trailers.get("grpc-status")), Some("0"), "{version}");

            soyox.shutdown(Some(1.0)).await;
            origin.close(Some(1.0)).await;
        }
    });
}

#[test]
fn a_gateway_neither_asks_for_nor_decodes_a_coding() {
    Harness::run(async {
        let coded = soyokaze::Compression::Gzip.encode(b"plain text").expect("gzip");
        let served = coded.clone();
        let origin = Harness::origin(move |request: Request| {
            let served = served.clone();
            async move {
                let asked = request.headers.get("accept-encoding").unwrap_or("none").to_owned();
                Response::new(200).with_header("content-encoding", "gzip").with_header("x-asked", asked).with_body(served)
            }
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        // RFC 9110 §7.7: what the client asked for, and what the origin
        // sent, go through untransformed.
        let client = soyokaze::Client::new(soyokaze::ClientConfig { role: soyokaze::Role::Proxy, cookies: false, hsts: false, versions: vec![soyokaze::Version::V1_1], ..soyokaze::ClientConfig::default() });
        let mut response = client.get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert_eq!(response.headers.get("x-asked"), Some("none"), "soyox adds no Accept-Encoding of its own");
        assert_eq!(response.headers.get("content-encoding"), Some("gzip"));
        assert_eq!(drain(&mut response.body, &mut response.trailers).await, coded.to_vec());
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_trailer_section_after_a_body_with_a_length_is_forwarded_over_http2() {
    Harness::run(async {
        // RFC 9113 §8.1: a message with Content-Length may still end with a
        // trailing HEADERS; passed on over HTTP/2 at both ends, it keeps it.
        // Large enough that soyox streams it rather than taking it whole, so
        // the trailer section comes after the length has all been read.
        let origin = Harness::origin(|_request: Request| async {
            let mut response = Response::new(200).with_header("content-length", (1u32 << 20).to_string()).with_body(vec![b'x'; 1 << 20]);
            response.trailers = Some(soyokaze::Headers::from_iter([("grpc-status", "0")]));
            response
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "version = \"h2\"", "", "")).await;
        let client = soyokaze::Client::new(soyokaze::ClientConfig { secure: false, cookies: false, hsts: false, versions: vec![soyokaze::Version::V2_0], ..soyokaze::ClientConfig::default() });
        let mut response = client.get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert!(response.headers.contains("content-length"), "the body went with its length: {:?}", response.headers);
        assert_eq!(drain(&mut response.body, &mut response.trailers).await.len(), 1 << 20);
        assert_eq!(response.trailers.as_ref().and_then(|trailers| trailers.get("grpc-status")), Some("0"));
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}
