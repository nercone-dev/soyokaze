//! A server that answers every request with the same body, for load testing
//! and conformance tools.
//!
//! It listens on three ports, each over its own transport:
//!
//! - `PORT`: plaintext TCP, HTTP/1.1 and HTTP/2 with prior knowledge (h2c).
//! - `PORT + 1`: TLS over TCP, HTTP/1.1 and HTTP/2 by ALPN.
//! - `PORT + 1` over UDP: QUIC, HTTP/3.
//!
//! The certificate is self-signed for `localhost` and written to `cert.pem`
//! and `key.pem` in the output directory, so another server (nginx, for a
//! comparison) can be given the same one.
//!
//! ```bash
//! cargo run --release --example bench_server -- 8080 4 13 /tmp/bench
//! ```
//!
//! The arguments are the base port, the number of worker threads, the body
//! size in octets, and the output directory, in that order; each has a
//! default.

use bytes::Bytes;

use soyokaze::models::{Body, Message, Port};
use soyokaze::protocol::base::{AnyConnection, Connection};
use soyokaze::{Error, Handler, Identity, Server, ServerConfig};

/// Answers every request on a connection with the same body.
struct Fixed {
    /// The body every response carries.
    body: Bytes,
}

impl Handler for Fixed {
    async fn on_connection(&self, mut connection: AnyConnection) {
        loop {
            let request = match connection.receive().await {
                Ok(request) => request,
                Err(Error::Stream { .. }) => continue,
                Err(_) => break,
            };

            let mut response = Message::response(200, connection.version());
            response.stream_id = request.stream_id;
            response.headers.get_or_insert_with(Default::default).append("content-type", "text/plain");
            response.body = Some(Body::Data(self.body.clone()));

            if connection.send(response).await.is_err() || !connection.reusable() {
                break;
            }
        }

        connection.close().await;
    }
}

/// The command line, with a default for everything left out.
struct Arguments {
    /// The plaintext port; TLS and QUIC take the next one.
    port: u16,
    /// The worker threads each server runs on.
    workers: usize,
    /// The response body size in octets.
    size: usize,
    /// Where the certificate and key are written.
    output: std::path::PathBuf,
}

impl Arguments {
    /// Reads the arguments in order, falling back to the defaults.
    fn read() -> Self {
        let mut arguments = std::env::args().skip(1);
        let port = arguments.next().and_then(|text| text.parse().ok()).unwrap_or(8080);
        let workers = arguments.next().and_then(|text| text.parse().ok()).unwrap_or(4);
        let size = arguments.next().and_then(|text| text.parse().ok()).unwrap_or(13);
        let output = arguments.next().map(Into::into).unwrap_or_else(std::env::temp_dir);

        Self { port, workers, size, output }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::read();

    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    std::fs::create_dir_all(&arguments.output)?;
    std::fs::write(arguments.output.join("cert.pem"), issued.cert.pem())?;
    std::fs::write(arguments.output.join("key.pem"), issued.signing_key.serialize_pem())?;

    let body = Bytes::from(vec![b'a'; arguments.size]);

    let plain = Server::new(ServerConfig::default());
    let secure = Server::new(ServerConfig {
        identity: Some(Identity::new(vec![issued.cert.pem().into_bytes()], issued.signing_key.serialize_pem().into_bytes())),
        ..ServerConfig::default()
    });

    // A QUIC port runs on as many workers only where SO_REUSEPORT gives each
    // its own socket; elsewhere (Windows) it runs on one.
    let quic_workers = if cfg!(unix) { arguments.workers } else { 1 };

    let plain = plain.run(Fixed { body: body.clone() }, &[Port::TCP(arguments.port)], arguments.workers)?;
    let quic = secure.run(Fixed { body: body.clone() }, &[Port::QUIC(arguments.port + 1)], quic_workers)?;
    let secure = secure.run(Fixed { body }, &[Port::TCP(arguments.port + 1)], arguments.workers)?;

    println!("plaintext {:?}, secure {:?} and {:?}, certificate in {}", plain.addresses(), secure.addresses(), quic.addresses(), arguments.output.display());

    // Runs until standard input ends or a line arrives on it.
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;

    plain.close(Some(1.0));
    secure.close(Some(1.0));
    quic.close(Some(1.0));
    Ok(())
}
