//! Reloading, shutting down, TLS listeners and the metrics endpoint.

mod support;

use std::time::Duration;

use soyokaze::{Client, ClientConfig, Method, Request};
use support::Harness;

/// A configuration answering `body` on listener "web" at `address`.
fn answering(address: &str, body: &str) -> String {
    format!(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"{address}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nrespond = {{ status = 200, body = \"{body}\" }}\n"
    )
}

#[test]
fn reload_swaps_a_valid_configuration_and_keeps_the_old_on_an_invalid_one() {
    Harness::run(async {
        let soyox = Harness::start(&answering("127.0.0.1:0", "first")).await;
        let url = Harness::url(&soyox, "web", "/");
        let bound = soyox.addresses("web")[0].to_string();
        let text = |body: &str| Harness::quiet(&answering("127.0.0.1:0", body));

        let error = soyox.reload_text("new.toml", &format!("{}\nnot toml", text("second"))).expect_err("a syntax error is refused");
        assert!(error.to_string().starts_with("new.toml:"), "{error}");
        assert_eq!(Harness::text(Harness::client().get(&url).await.expect("response")).await, "first", "the old configuration keeps serving");

        soyox.reload_text("new.toml", &text("second")).expect("a valid configuration is taken");
        assert_eq!(Harness::text(Harness::client().get(&url).await.expect("response")).await, "second");

        let moved = Harness::quiet(&answering("127.0.0.1:1", "third"));
        assert!(soyox.reload_text("new.toml", &moved).is_err(), "a listener cannot move without a restart");
        assert_eq!(Harness::text(Harness::client().get(&url).await.expect("response")).await, "second");
        assert_eq!(soyox.addresses("web")[0].to_string(), bound);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn shutdown_lets_requests_in_flight_finish() {
    Harness::run(async {
        let (arrived, mut requests) = tokio::sync::mpsc::channel(1);
        let origin = Harness::origin(move |_request: Request| {
            let arrived = arrived.clone();
            async move {
                let (release, wait) = tokio::sync::oneshot::channel();
                arrived.send(release).await.expect("the test is waiting for the request");
                wait.await.expect("the test releases the response");
                soyokaze::PlainTextResponse::new("late")
            }
        })
        .await;
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"http://{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nproxy = {{ upstream = \"app\" }}\n",
            origin.address().expect("address")
        );
        let soyox = Harness::start(&text).await;
        let url = Harness::url(&soyox, "web", "/");
        let in_flight = tokio::spawn(async move { Harness::text(Harness::client().get(&url).await.expect("the request finishes")).await });

        // Wait until the request has reached the origin, then hold its
        // response until the listener has stopped accepting connections.
        let release = tokio::time::timeout(Duration::from_secs(10), requests.recv()).await.expect("no request reached the origin").expect("origin closed");
        let address = soyox.addresses("web")[0];
        tokio::time::timeout(Duration::from_secs(4), async {
            let closing = tokio::spawn(soyox.shutdown(Some(5.0)));
            loop {
                match tokio::net::TcpStream::connect(address).await {
                    Ok(_) => {}
                    // A probe already in the accept queue may be reset as the listener closes.
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => break,
                    Err(error) => panic!("checking the listener: {error}"),
                }
                tokio::task::yield_now().await;
            }
            assert!(!closing.is_finished(), "shutdown finished with a request still in flight");
            release.send(()).expect("the origin was still serving");
            closing.await.expect("shutdown completed");
            assert_eq!(in_flight.await.expect("joined"), "late");
        })
        .await
        .expect("the drain ends when the last request does");
        origin.close(Some(1.0)).await;
    });
}

#[test]
fn shutdown_stops_accepting() {
    Harness::run(async {
        let soyox = Harness::start(&answering("127.0.0.1:0", "x")).await;
        let url = Harness::url(&soyox, "web", "/");
        soyox.shutdown(Some(1.0)).await;
        assert!(Harness::client().get(&url).timeout(2.0).await.is_err());
    });
}

#[test]
fn metrics_are_served_on_their_own_listener() {
    Harness::run(async {
        let text = format!("{}\n[metrics]\naddress = \"127.0.0.1:0\"\n", answering("127.0.0.1:0", "x"));
        let soyox = Harness::start(&text).await;
        Harness::client().get(&Harness::url(&soyox, "web", "/")).await.expect("response");
        let address = soyox.metrics_address().expect("a metrics listener");
        let response = Harness::client().get(&format!("http://{address}/metrics")).await.expect("response");
        assert!(response.headers.get("content-type").is_some_and(|value| value.starts_with("text/plain; version=0.0.4")));
        let body = Harness::text(response).await;
        assert!(body.contains("soyox_responses_total{listener=\"web\",class=\"2xx\"} 1"), "{body}");
        assert!(body.contains("# TYPE soyox_request_duration_seconds histogram"));
        assert_eq!(Harness::client().get(&format!("http://{address}/other")).await.expect("response").status_code, 404);
        assert_eq!(
            Harness::client().get(&Harness::url(&soyox, "web", "/metrics")).await.expect("response").status_code,
            200,
            "metrics are not on the public listener"
        );
        soyox.shutdown(Some(1.0)).await;
    });
}

/// A self-signed certificate and key for `name`, written under `directory`.
fn certificate(directory: &std::path::Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let issued = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters").self_signed(&key).expect("certificate");
    let certificate = directory.join(format!("{name}.crt"));
    let private = directory.join(format!("{name}.key"));
    std::fs::write(&certificate, issued.pem()).expect("certificate file");
    std::fs::write(&private, key.serialize_pem()).expect("key file");
    (certificate, private, issued.pem().into_bytes())
}

#[test]
fn tls_listeners_pick_certificates_by_name_and_send_hsts() {
    Harness::run(async {
        let directory = Harness::directory("tls");
        let (a_cert, a_key, a_pem) = certificate(&directory, "a.test");
        let (b_cert, b_key, b_pem) = certificate(&directory, "b.test");
        let text = format!(
            "[[listener]]\nname = \"tls\"\nprotocol = \"https\"\naddress = \"127.0.0.1:0\"\n[[listener.certificate]]\ncertificate = \"{}\"\nkey = \"{}\"\nnames = [\"a.test\"]\n[[listener.certificate]]\ncertificate = \"{}\"\nkey = \"{}\"\nnames = [\"b.test\"]\n[[server]]\nnames = [\"a.test\", \"b.test\"]\n[server.options]\nhsts = {{ max_age = \"1d\" }}\n[[server.route]]\nprefix = \"/\"\nrespond = {{ status = 200, body = \"secure\" }}\n",
            a_cert.display(),
            a_key.display(),
            b_cert.display(),
            b_key.display()
        );
        let soyox = Harness::start(&text).await;
        let port = soyox.addresses("tls")[0].port();

        for (name, pem) in [("a.test", a_pem), ("b.test", b_pem)] {
            let mut config = ClientConfig {
                cookies: false,
                hsts: false,
                versions: vec![soyokaze::Version::V2_0, soyokaze::Version::V1_1],
                roots: Some(vec![pem]),
                ..ClientConfig::default()
            };
            config.resolver = std::sync::Arc::new(Loopback);
            let client = Client::new(config);
            let response = client.send(Request::new(Method::GET, format!("https://{name}:{port}/"))).await.unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(response.status_code, 200);
            // RFC 6797 §6.1.
            assert_eq!(response.headers.get("strict-transport-security"), Some("max-age=86400"));
            assert_eq!(Harness::text(response).await, "secure");
        }
        soyox.shutdown(Some(1.0)).await;
    });
}

/// Resolves every name to loopback.
struct Loopback;

impl soyokaze::Resolver for Loopback {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, soyokaze::Error>> + Send + 'a>> {
        Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]) })
    }
}

#[test]
fn the_check_flag_validates_and_exits() {
    let directory = Harness::directory("check");
    let good = directory.join("good.toml");
    std::fs::write(&good, answering("127.0.0.1:0", "x")).expect("file");
    let bad = directory.join("bad.toml");
    std::fs::write(&bad, "[[listener]]\nname = 1\n").expect("file");

    let binary = env!("CARGO_BIN_EXE_soyox");
    let passed = std::process::Command::new(binary).arg("--check").arg(&good).output().expect("runs");
    assert!(passed.status.success());
    let failed = std::process::Command::new(binary).arg("--check").arg(&bad).output().expect("runs");
    assert!(!failed.status.success());
    let message = String::from_utf8_lossy(&failed.stderr);
    assert!(message.contains("bad.toml:2"), "{message}");
}

#[test]
fn a_second_signal_stops_at_once() {
    use std::io::{Read, Write};

    let directory = Harness::directory("signals");
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = Harness::closed_port();
    let file = directory.join("soyox.toml");
    std::fs::write(
        &file,
        Harness::quiet(&format!(
            "[global]\nshutdown_timeout = 0\n[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:{port}\"\n[[upstream]]\nname = \"app\"\n[[upstream.server]]\nurl = \"http://{}\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nproxy = {{ upstream = \"app\" }}\n",
            origin.local_addr().expect("address")
        )),
    )
    .expect("file");
    let mut soyox = std::process::Command::new(env!("CARGO_BIN_EXE_soyox")).arg("--config").arg(&file).spawn().expect("runs");
    let patience = std::time::Instant::now() + Duration::from_secs(30);
    let mut client = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(_) if std::time::Instant::now() < patience => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("soyox does not listen: {error}"),
        }
    };
    // A request the origin takes and never answers holds the drain open.
    client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("write");
    let (mut held, _) = origin.accept().expect("the request reaches the origin");
    let _ = held.read(&mut [0; 1024]).expect("read");

    let interrupt = || std::process::Command::new("kill").args(["-INT", &soyox.id().to_string()]).status().expect("kill");
    interrupt();
    std::thread::sleep(Duration::from_millis(500));
    interrupt();
    let status = loop {
        match soyox.try_wait().expect("wait") {
            Some(status) => break status,
            None if std::time::Instant::now() < patience => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = soyox.kill();
                panic!("the second signal was ignored");
            }
        }
    };
    assert_eq!(status.code(), Some(1), "it stopped before every request was answered");
}
