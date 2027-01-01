//! The blocking client and server.

use std::io::Read;

use soyokaze::blocking;
use soyokaze::types::{Body, Method, Port, Request, Response, Version};
use soyokaze::{ClientConfig, Error, ServerConfig};

fn echo(request: Request) -> Response {
    let body = match &request.body {
        Some(Body::Data(data)) => data.to_vec(),
        Some(Body::Text(text)) => text.clone().into_bytes(),
        _ => Vec::new(),
    };
    let method = request.method.as_str().to_owned();
    Response::new(200).with_header("x-method", method).with_body(body)
}

fn serve(version: Version) -> (blocking::Server, blocking::ServerHandle, blocking::Client, String) {
    let server = blocking::Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() }).expect("no runtime");
    let handle = server.serve(echo, &[Port::TCP(0)]).expect("the port did not bind");
    let port = handle.address().expect("no address").port();
    let client = blocking::Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() }).expect("no runtime");
    (server, handle, client, format!("http://127.0.0.1:{port}"))
}

#[test]
fn a_blocking_client_reaches_a_blocking_server() {
    for version in [Version::V1_1, Version::V2_0] {
        let (_server, handle, client, base) = serve(version);

        let response = client.post(&format!("{base}/echo"), "hello").send().unwrap_or_else(|error| panic!("{version}: {error}"));
        assert_eq!(response.status_code, 200, "{version}");
        assert_eq!(response.headers.get("x-method"), Some("POST"), "{version}");
        assert_eq!(response.text().expect("the body did not arrive"), "hello", "{version}");

        let response = client.get(&format!("{base}/")).header("x-test", "1").send().expect("the request failed");
        assert_eq!(response.bytes().expect("the body did not arrive").len(), 0);

        handle.close(Some(1.0)).expect("the server did not close");
    }
}

#[test]
fn a_response_body_reads_as_a_stream() {
    let (_server, handle, client, base) = serve(Version::V1_1);

    let payload = vec![0x42u8; 300_000];
    let mut response = client.put(&format!("{base}/"), payload.clone()).send().expect("the request failed");
    let mut read = Vec::new();
    let mut piece = [0u8; 1000];
    loop {
        let len = response.read(&mut piece).expect("the body did not read");
        if len == 0 {
            break;
        }
        read.extend_from_slice(&piece[..len]);
    }
    assert_eq!(read, payload);

    handle.close(Some(1.0)).expect("the server did not close");
}

#[test]
fn a_panicking_handler_is_answered_500() {
    let server = blocking::Server::default();
    let handle = server.serve(|_request: Request| -> Response { panic!("the handler gave up") }, &[Port::TCP(0)]).expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
    let response = client.get(&format!("http://127.0.0.1:{port}/")).send().expect("the request failed");
    assert_eq!(response.status_code, 500);

    handle.close(Some(1.0)).expect("the server did not close");
}

/// A blocking call made from a task would stall the runtime; it is refused
/// with an error rather than panicking or deadlocking.
#[tokio::test]
async fn a_blocking_call_inside_a_runtime_is_refused() {
    let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
    let sent = client.get("http://127.0.0.1:9/").send();
    assert!(matches!(sent, Err(Error::Invalid(_))), "{:?}", sent.err());

    let server = blocking::Server::default();
    assert!(matches!(server.serve(echo, &[Port::TCP(0)]), Err(Error::Invalid(_))));
}

/// `spawn_blocking` is where async code runs blocking code, and Tokio lets
/// it wait, so a blocking call there goes through.
#[tokio::test]
async fn a_blocking_call_from_spawn_blocking_is_allowed() {
    let server = soyokaze::Server::default();
    let handle = server.serve(|_request: Request| async { Response::new(204) }, &[Port::TCP(0)]).await.expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let status = tokio::task::spawn_blocking(move || {
        let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
        client.get(&format!("http://127.0.0.1:{port}/")).send().map(|response| response.status_code)
    })
    .await
    .expect("the task failed");
    assert_eq!(status.ok(), Some(204));

    handle.close(Some(1.0)).await;
}

/// A blocking server's handler may itself use a blocking client: it runs on
/// a blocking thread.
#[test]
fn a_blocking_handler_can_use_a_blocking_client() {
    let (_upstream_server, upstream, _, upstream_base) = serve(Version::V1_1);
    let server = blocking::Server::default();
    let handle = server
        .serve(
            move |_request: Request| {
                let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
                let fetched = client.post(&format!("{upstream_base}/"), "relayed").send().and_then(|response| response.text());
                Response::new(200).with_body(fetched.unwrap_or_else(|error| error.to_string()))
            },
            &[Port::TCP(0)],
        )
        .expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
    let text = client.get(&format!("http://127.0.0.1:{port}/")).send().and_then(|response| response.text());
    assert_eq!(text.ok().as_deref(), Some("relayed"));

    handle.close(Some(1.0)).expect("the server did not close");
    upstream.close(Some(1.0)).expect("the upstream did not close");
}

#[test]
fn a_blocking_call_outside_any_runtime_is_allowed() {
    let runtime = blocking::Runtime::new().expect("no runtime");
    assert_eq!(runtime.block_on(async { Ok::<_, Error>(7) }).ok(), Some(7));
}

/// A thread that has entered a runtime without driving it — under
/// `Handle::enter`, as a blocking pool thread is — may wait.
#[test]
fn a_blocking_call_under_an_entered_handle_is_allowed() {
    let other = tokio::runtime::Builder::new_current_thread().build().expect("no runtime");
    let _entered = other.enter();
    let runtime = blocking::Runtime::new().expect("no runtime");
    assert_eq!(runtime.block_on(async { Ok::<_, Error>(7) }).ok(), Some(7));
}

/// A panic of the future's own is not taken for a refusal: it goes on as
/// the panic it is, with its own payload, wherever the call was made from.
#[test]
fn a_panic_of_the_futures_own_goes_on() {
    let runtime = blocking::Runtime::new().expect("no runtime");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(async { panic!("the future's own") as Result<(), Error> })));
    let payload = panicked.expect_err("the panic was swallowed");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"the future's own"));

    let other = tokio::runtime::Builder::new_current_thread().build().expect("no runtime");
    let _entered = other.enter();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(async { panic!("the future's own") as Result<(), Error> })));
    let payload = panicked.expect_err("the panic was swallowed");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"the future's own"));
}

/// A WebSocket opened by a blocking client carries messages both ways.
#[test]
fn a_blocking_websocket_carries_messages() {
    #[derive(Clone)]
    struct Echo;

    impl soyokaze::Handler for Echo {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(404)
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
    }

    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("no runtime");
    let handle = runtime.block_on(soyokaze::Server::new(ServerConfig::default()).serve(Echo, &[Port::TCP(0)])).expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
    let mut socket = client.websocket(&format!("ws://127.0.0.1:{port}/")).expect("the handshake failed");
    socket.write("hello").expect("the message was not sent");
    let answer = socket.read().expect("nothing was read");
    assert_eq!(answer, Some(soyokaze::WebSocketMessage::Text("hello".into())));
    socket.close(soyokaze::CloseCode::Normal, "").expect("the socket did not close");

    runtime.block_on(handle.close(Some(1.0)));
}

#[test]
fn a_request_can_be_built_whole() {
    let client = blocking::Client::new(ClientConfig { secure: false, ..ClientConfig::default() }).expect("no runtime");
    let builder =
        client.request(Request::new(Method::PATCH, "http://127.0.0.1:9/x")).params(&[("a", "1")]).timeout(1.0).priority(soyokaze::Priority::new(1, false));
    assert_eq!(builder.request().method, Method::PATCH);
    assert_eq!(builder.request().headers.get("priority"), Some("u=1"));
    assert!(builder.request().target.contains("a=1"));
}

/// A name lookup cannot be cancelled, and one that never answers must not
/// hold the thread that drops the client for as long as it runs.
#[test]
fn dropping_a_client_does_not_wait_out_a_stuck_lookup() {
    struct Stuck;
    impl soyokaze::api::client::Resolver for Stuck {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, Error>> + Send + 'a>> {
            Box::pin(async {
                let _ = tokio::task::spawn_blocking(|| std::thread::sleep(std::time::Duration::from_secs(60))).await;
                Ok(Vec::new())
            })
        }
    }

    let mut config = ClientConfig { resolver: std::sync::Arc::new(Stuck), ..ClientConfig::default() };
    config.limits.connection_timeout = 0.1;
    let client = blocking::Client::new(config).expect("no runtime");
    assert!(matches!(client.get("http://stuck.test/").send(), Err(Error::Timeout(_))));

    let began = std::time::Instant::now();
    drop(client);
    assert!(began.elapsed() < std::time::Duration::from_secs(20), "the drop took {:?}", began.elapsed());
}
