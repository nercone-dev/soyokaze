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
            Response::new(200)
                .with_header("connection", "x-hop")
                .with_header("x-hop", "1")
                .with_header("keep-alive", "timeout=9")
                .with_header("x-end", "2")
                .with_body("ok")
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
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/"))
            .with_header("x-forwarded-for", "6.6.6.6")
            .with_header("forwarded", "for=6.6.6.6")
            .with_header("x-forwarded-port", "1")
            .with_header("x-forwarded-prefix", "/forged")
            .with_header("x-forwarded-ssl", "on")
            .with_header("x-real-ip", "6.6.6.6")
            .with_header("x_real_ip", "6.6.6.6")
            .with_header("host", "site.test");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        for name in ["x-forwarded-port", "x-forwarded-prefix", "x-forwarded-ssl", "x-real-ip", "x_real_ip"] {
            assert!(field(&echo, name).is_empty(), "{name} was made up by the client");
        }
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

/// What the operator sets is not the client's, and a trusted proxy's fields
/// of the kind it writes are kept.
#[test]
fn forwarding_fields_someone_vouches_for_are_passed_on() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let set = "[server.route.options.request_headers]\nset = { x-forwarded-port = \"443\" }\n";
        for (global, set, port, real) in [("", set, vec!["443"], vec![]), ("trusted_proxies = [\"127.0.0.1\"]", "", vec!["8443"], vec!["203.0.113.7"])] {
            let soyox = Harness::start(&format!("{}{set}", gateway(&[origin_url(&origin)], "", "", global))).await;
            let request =
                Request::new(Method::GET, Harness::url(&soyox, "web", "/")).with_header("x-forwarded-port", "8443").with_header("x-real-ip", "203.0.113.7");
            let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
            assert_eq!(field(&echo, "x-forwarded-port"), port);
            assert_eq!(field(&echo, "x-real-ip"), real);
            soyox.shutdown(Some(1.0)).await;
        }
        origin.close(Some(1.0)).await;
    });
}

/// RFC 4291 §2.5.5.2: `::ffff:a.b.c.d` is how a socket for both families
/// shows an IPv4 node, not another address.
#[test]
fn an_ipv4_client_of_a_dual_stack_listener_keeps_its_address() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let text = gateway(&[origin_url(&origin)], "", "forwarded = \"both\"", "").replace("127.0.0.1:0", "[::]:0");
        let soyox = Harness::start(&text).await;
        let url = format!("http://127.0.0.1:{}/", soyox.addresses("web")[0].port());
        let echo = Harness::text(Harness::client().get(&url).await.expect("response")).await;
        assert_eq!(field(&echo, "x-forwarded-for"), ["127.0.0.1"]);
        assert!(field(&echo, "forwarded")[0].starts_with("for=127.0.0.1;"), "{echo}");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn forwarding_fields_from_trusted_proxies_are_extended() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "forwarded = \"both\"", "trusted_proxies = [\"127.0.0.1\"]")).await;
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/"))
            .with_header("x-forwarded-for", "203.0.113.7")
            .with_header("forwarded", "for=203.0.113.7;proto=https")
            .with_header("host", "site.test");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        assert_eq!(field(&echo, "x-forwarded-for"), ["203.0.113.7, 127.0.0.1"]);
        // The proxy writes X-Forwarded-For; the Forwarded it passed on is its
        // client's own word. RFC 7239 §7.4: one is made from the other.
        assert_eq!(field(&echo, "forwarded"), ["for=203.0.113.7, for=127.0.0.1;proto=http;host=site.test"]);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn only_the_fields_trusted_proxies_write_are_believed() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox =
            Harness::start(&gateway(&[origin_url(&origin)], "", "forwarded = \"both\"", "trusted_proxies = [\"127.0.0.1\"]\nforwarded_fields = \"forwarded\""))
                .await;
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/"))
            .with_header("forwarded", "for=203.0.113.7;proto=https;host=site.test")
            .with_header("x-forwarded-for", "6.6.6.6")
            .with_header("x-forwarded-proto", "gopher")
            .with_header("x-forwarded-host", "forged.test");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        assert_eq!(field(&echo, "x-forwarded-for"), ["203.0.113.7, 127.0.0.1"]);
        assert_eq!(field(&echo, "x-forwarded-proto"), ["https"]);
        assert_eq!(field(&echo, "x-forwarded-host"), ["site.test"]);
        // RFC 7239 §4: each hop appends its element.
        assert!(field(&echo, "forwarded")[0].starts_with("for=203.0.113.7;proto=https;host=site.test, for=127.0.0.1;"), "{echo}");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_forwarding_field_spelt_with_underscores_is_dropped() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        // RFC 3875 §4.1.18: CGI writes both spellings as one variable.
        let request = Request::new(Method::GET, Harness::url(&soyox, "web", "/"))
            .with_header("x_forwarded_for", "6.6.6.6")
            .with_header("x-forwarded_proto", "https")
            .with_header("x_other", "1");
        let echo = Harness::text(Harness::client().send(request).await.expect("response")).await;
        assert!(field(&echo, "x_forwarded_for").is_empty() && field(&echo, "x-forwarded_proto").is_empty(), "{echo}");
        assert_eq!(field(&echo, "x_other"), ["1"]);
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_client_cannot_name_away_what_soyox_adds() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let text = format!("{}[server.route.options.request_headers]\nset = {{ x-verified = \"no\" }}\n", gateway(&[origin_url(&origin)], "", "", ""));
        let soyox = Harness::start(&text).await;
        // RFC 9110 §7.6.1: the options name fields of the message received,
        // here two lines of them, one with an octet that is not UTF-8.
        let request =
            b"GET / HTTP/1.1\r\nHost: x\r\nX-Verified: yes\r\nX-Hop: 1\r\nConnection: x-verified, x-request-id, close\r\nConnection: \xff, x-hop\r\n\r\n";
        let echo = Harness::raw(soyox.addresses("web")[0], request, 5.0).await;
        assert_eq!(field(&echo, "x-verified"), ["no"], "{echo}");
        assert!(echo.lines().any(|line| line.starts_with("x-request-id: ")), "{echo}");
        assert!(field(&echo, "x-hop").is_empty(), "{echo}");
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
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "timeouts = { response = \"1s\" }", "")).await;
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

/// RFC 9112 §9.5: a server may close an idle connection just as a request
/// goes out on it. That says as much of every other idle one, so the request
/// goes again on a new connection, and the server is not held to have failed.
#[test]
fn a_request_an_idle_connection_lost_is_sent_on_a_new_one() {
    Harness::run(async {
        // Answers one request a connection, and closes when a second comes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let together = Arc::new(tokio::sync::Barrier::new(3));
        let (meeting, seen) = (Arc::clone(&together), Arc::new(AtomicUsize::new(0)));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (meeting, first) = (Arc::clone(&meeting), seen.fetch_add(1, Ordering::SeqCst) < 3);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    let _ = stream.read(&mut buffer).await;
                    if first {
                        meeting.wait().await;
                    }
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    let _ = stream.read(&mut buffer).await;
                });
            }
        });
        let soyox = Harness::start(&gateway(&[url], "retries = 0\nmax_fails = 1", "", "")).await;
        let target = Harness::url(&soyox, "web", "/");
        let fetch = || async { Harness::client().get(&target).await.expect("response").status_code };
        // Three at once, so three connections are left idle.
        assert_eq!(tokio::join!(fetch(), fetch(), fetch()), (200, 200, 200));
        assert_eq!(fetch().await, 200);
        assert_eq!(rotation(&soyox), [true]);
        soyox.shutdown(Some(1.0)).await;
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

/// An RFC 6455 §4.1 handshake for `/`, with `fields` besides.
fn handshake(fields: &str) -> String {
    format!(
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{fields}\r\n"
    )
}

/// Whether each server of the only upstream is in rotation.
fn rotation(soyox: &soyox::runtime::Runtime) -> Vec<bool> {
    let group = Arc::clone(&soyox.state.current().upstreams[0]);
    group.peers.iter().map(|peer| peer.available(group.now())).collect()
}

#[test]
fn credentials_soyox_checked_do_not_go_upstream() {
    Harness::run(async {
        let origin = Harness::echo().await;
        let users = Harness::directory("tunnel-auth").join("users");
        let hash = soyox::auth::PasswordHash::generate("pw", soyox::auth::PasswordHash::MIN_ITERATIONS).expect("hash");
        std::fs::write(&users, format!("alice:{}\n", hash.encode())).expect("users");
        let text = format!("{}[server.route.options]\nauth = {{ users = \"{}\" }}\n", gateway(&[origin_url(&origin)], "", "", ""), users.display());
        let soyox = Harness::start(&text).await;
        let address = soyox.addresses("web")[0];
        assert!(Harness::raw(address, handshake("").as_bytes(), 2.0).await.starts_with("HTTP/1.1 401 "));
        let credentials = format!("Authorization: Basic {}\r\n", soyokaze::codecs::base64::Base64::encode(b"alice:pw"));
        for request in [handshake(&credentials), format!("GET / HTTP/1.1\r\nHost: x\r\n{credentials}\r\n")] {
            let echo = Harness::raw(address, request.as_bytes(), 2.0).await;
            assert!(echo.starts_with("HTTP/1.1 200 ") && echo.contains("GET /\n"), "{echo}");
            assert!(!echo.contains("authorization"), "{echo}");
        }
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_refused_upgrade_leaves_the_connection_in_use() {
    Harness::run(async {
        let origin = Harness::origin(|_request: Request| async { Response::new(403) }).await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "", "", "")).await;
        // RFC 9112 §9.3: persistent unless a side says close.
        let answers = Harness::raw(soyox.addresses("web")[0], handshake("").repeat(2).as_bytes(), 2.0).await;
        assert_eq!(answers.matches("HTTP/1.1 403 ").count(), 2, "{answers}");
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_tunnel_that_could_not_be_opened_is_in_the_error_log() {
    Harness::run(async {
        let file = Harness::directory("tunnel-log").join("error.log");
        let upstream = format!("127.0.0.1:{}", Harness::closed_port());
        let text = format!("[log]\naccess = false\nerror = \"{}\"\n{}", file.display(), gateway(&[format!("http://{upstream}")], "", "", ""));
        let metrics = Arc::new(soyox::metrics::Metrics::default());
        let generation = soyox::generation::Generation::parse("test.toml", &text, &metrics).unwrap_or_else(|error| panic!("{error}"));
        let soyox = soyox::runtime::Runtime::start(generation, metrics, None).await.expect("soyox starts");
        assert!(Harness::raw(soyox.addresses("web")[0], handshake("").as_bytes(), 2.0).await.starts_with("HTTP/1.1 502 "));
        soyox.shutdown(Some(1.0)).await;
        let log = std::fs::read_to_string(&file).expect("a log");
        assert!(log.contains("[warn] upstream \"app\"") && log.contains(&upstream), "{log}");
    });
}

#[test]
fn an_upgrade_no_tunnel_can_carry_is_a_plain_request() {
    Harness::run(async {
        let origin = Harness::echo().await;
        // RFC 9110 §7.8: a server may ignore Upgrade. Upstream servers
        // reached over HTTP/2 alone have no tunnel for it, and one with
        // content is no RFC 6455 §4.1 handshake.
        for (version, fields, body) in [("h2", "", 0), ("http/1.1", "Content-Length: 1\r\n", 1)] {
            let soyox = Harness::start(&gateway(&[origin_url(&origin)], &format!("version = \"{version}\"\nmax_fails = 1"), "", "")).await;
            let echo = Harness::raw(soyox.addresses("web")[0], format!("{}{}", handshake(fields), "x".repeat(body)).as_bytes(), 2.0).await;
            assert!(echo.starts_with("HTTP/1.1 200 ") && echo.contains(&format!("body: {body}\n")), "{version}: {echo}");
            assert!(field(&echo, "upgrade").is_empty(), "{version}: {echo}");
            assert_eq!(rotation(&soyox), [true], "{version}");
            soyox.shutdown(Some(1.0)).await;
        }
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn a_slow_client_is_not_held_against_the_server() {
    Harness::run(async {
        let origin = Harness::origin(|mut request: Request| async move {
            let _ = request.bytes().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            Response::new(200)
        })
        .await;
        let soyox = Harness::start(&gateway(&[origin_url(&origin)], "max_fails = 1\nfail_timeout = \"60s\"\ntimeouts = { response = \"1s\" }", "", "")).await;
        let address = soyox.addresses("web")[0];
        let upload =
            |length: usize, sent: usize| format!("POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{}", "x".repeat(sent));
        let answer = Harness::raw(address, upload(1 << 20, 10).as_bytes(), 5.0).await;
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert_eq!(rotation(&soyox), [true], "the rest of the upload never came");
        let answer = Harness::raw(address, upload(1 << 20, 1 << 20).as_bytes(), 5.0).await;
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert_eq!(rotation(&soyox), [false], "the server had the whole request and did not answer");
        soyox.shutdown(Some(0.1)).await;
        origin.close(Some(0.1)).await;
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
        let origin = soyokaze::Server::default()
            .serve(|_request: Request| async { soyokaze::PlainTextResponse::new("over a socket") }, &[soyokaze::Port::UDS(origin_socket.display().to_string())])
            .await
            .expect("origin");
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
        let soyox = Harness::start(&gateway(
            &[origin_url(&sick), origin_url(&healthy)],
            "retries = 0\n[upstream.health]\npath = \"/health\"\ninterval = \"50ms\"\ntimeout = \"1s\"",
            "",
            "",
        ))
        .await;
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
fn a_server_that_does_not_answer_delays_no_others_health_check() {
    Harness::run(async {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let silent = format!("http://{}", silent.local_addr().map(|address| (address, std::mem::forget(silent))).expect("address").0);
        let (origin, checked) = counting().await;
        let soyox =
            Harness::start(&gateway(&[silent.clone(), silent, origin_url(&origin)], "[upstream.health]\ninterval = \"50ms\"\ntimeout = \"5s\"", "", "")).await;
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            while checked.load(Ordering::SeqCst) < 5 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a check every interval, whatever the others do");
        soyox.shutdown(Some(0.1)).await;
        origin.close(Some(1.0)).await;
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
            let hint = tokio::time::timeout(std::time::Duration::from_secs(5), hints.recv())
                .await
                .unwrap_or_else(|_| panic!("{version}: the hint did not come ahead of the final response"))
                .expect("hook");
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
        let client = soyokaze::Client::new(soyokaze::ClientConfig {
            role: soyokaze::Role::Proxy,
            cookies: false,
            hsts: false,
            versions: vec![soyokaze::Version::V1_1],
            ..soyokaze::ClientConfig::default()
        });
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
        let client = soyokaze::Client::new(soyokaze::ClientConfig {
            secure: false,
            cookies: false,
            hsts: false,
            versions: vec![soyokaze::Version::V2_0],
            ..soyokaze::ClientConfig::default()
        });
        let mut response = client.get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        assert!(response.headers.contains("content-length"), "the body went with its length: {:?}", response.headers);
        assert_eq!(drain(&mut response.body, &mut response.trailers).await.len(), 1 << 20);
        assert_eq!(response.trailers.as_ref().and_then(|trailers| trailers.get("grpc-status")), Some("0"));
        soyox.shutdown(Some(1.0)).await;
        origin.close(Some(1.0)).await;
    });
}

/// RFC 9112 §9.5: an upstream may answer before it has read the whole
/// request, and then close. Its answer goes to the client, and not a 502 for
/// the upload that could not be finished.
#[test]
fn an_early_answer_from_an_upstream_reaches_the_client() {
    Harness::run(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = [0u8; 1024];
                let _ = stream.read(&mut head).await;
                let answer = b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, answer).await;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });

        let soyox = Harness::start(&gateway(&[url], "", "", "")).await;
        for _ in 0..3 {
            let (sender, body) = soyokaze::BodyStream::channel(1, None);
            sender.send("the first of many").await.expect("the body took nothing");
            let request = Request::new(Method::POST, Harness::url(&soyox, "web", "/upload")).with_body(soyokaze::Body::Stream(body));
            let answer = tokio::time::timeout(std::time::Duration::from_secs(5), Harness::client().send(request)).await.expect("stalled").expect("response");
            assert_eq!(answer.status_code, 413);
            assert_eq!(Harness::text(answer).await, "big");
        }
        soyox.shutdown(Some(1.0)).await;
    });
}
