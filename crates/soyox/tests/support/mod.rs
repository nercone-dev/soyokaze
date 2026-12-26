//! What the integration tests share: running a test on a runtime, starting
//! soyox from a configuration's text, and starting origin servers for it to
//! proxy to.

#![allow(dead_code)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use soyokaze::{Client, ClientConfig, Handler, Port, Request, Response, Server, ServerConfig, ServerHandle, Version};
use soyox::generation::Generation;
use soyox::metrics::Metrics;
use soyox::runtime::Runtime;

/// The test harness.
pub struct Harness;

impl Harness {
    /// Runs `test` on a multi-threaded runtime whose threads have the stack
    /// soyox runs with.
    pub fn run<F: Future<Output = ()> + Send + 'static>(test: F) {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).thread_stack_size(8 << 20).enable_all().build().expect("runtime");
        runtime.block_on(async move { tokio::spawn(test).await.expect("the test panicked") });
    }

    /// [`Harness::run`] for a test whose future cannot move between
    /// threads; it is polled on the test's own thread.
    pub fn run_local<F: Future<Output = ()>>(test: F) {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).thread_stack_size(8 << 20).enable_all().build().expect("runtime");
        runtime.block_on(test);
    }

    /// `text` with the logs turned off, ahead of whatever it says.
    pub fn quiet(text: &str) -> String {
        format!("[log]\naccess = false\nerror = false\n\n{text}")
    }

    /// Loads `text` (logs off) and starts serving it.
    pub async fn start(text: &str) -> Runtime {
        let metrics = Arc::new(Metrics::default());
        let generation = Generation::parse("test.toml", &Self::quiet(text), &metrics).unwrap_or_else(|error| panic!("{error}"));
        Runtime::start(generation, metrics, None).await.expect("soyox starts")
    }

    /// The error loading `text` gives.
    pub fn refuse(text: &str) -> String {
        match Generation::parse("test.toml", text, &Metrics::default()) {
            Ok(_) => panic!("the configuration was accepted"),
            Err(error) => error.to_string(),
        }
    }

    /// `http://ADDRESS` of listener `name`, followed by `path`.
    pub fn url(runtime: &Runtime, name: &str, path: &str) -> String {
        let address = runtime.addresses(name)[0];
        format!("http://{address}{path}")
    }

    /// A client that keeps no state between requests and speaks
    /// HTTP/1.1.
    pub fn client() -> Client {
        Client::new(ClientConfig { cookies: false, hsts: false, versions: vec![Version::V1_1], ..ClientConfig::default() })
    }

    /// Starts `handler` on a loopback port.
    pub async fn origin<H: Handler>(handler: H) -> ServerHandle {
        let config = ServerConfig { server_header: false, ..ServerConfig::default() };
        Server::new(config).serve(handler, &[Port::TCP(0)]).await.expect("the origin starts")
    }

    /// An origin that answers every request with what it received: the
    /// method and target on the first line, then each field.
    pub async fn echo() -> ServerHandle {
        Self::origin(|mut request: Request| async move {
            let body = request.bytes().await.unwrap_or_default();
            let mut text = format!("{} {}\n", request.method.as_str(), request.target);
            for (name, value) in request.headers.iter() {
                text.push_str(&format!("{name}: {value}\n"));
            }
            text.push_str(&format!("body: {}\n", body.len()));
            soyokaze::PlainTextResponse::new(text)
        })
        .await
    }

    /// A port nothing listens on.
    pub fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    }

    /// A fresh directory for one test.
    pub fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("soyox-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("directory");
        path
    }

    /// Writes `request` to `address` as it is and returns what comes back
    /// until the server closes, or goes quiet for `patience` seconds.
    pub async fn raw(address: std::net::SocketAddr, request: &[u8], patience: f64) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(address).await.expect("connect");
        stream.write_all(request).await.expect("write");
        let mut answer = Vec::new();
        while let Ok(Ok(1..)) = tokio::time::timeout(std::time::Duration::from_secs_f64(patience), stream.read_buf(&mut answer)).await {}
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// A response's body as text.
    pub async fn text(response: Response) -> String {
        let mut response = response;
        response.text().await.unwrap_or_default()
    }
}
