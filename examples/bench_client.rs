//! A load generator built on this crate's own client.
//!
//! It opens a number of connections to one URL and sends requests on each,
//! one after another, for a fixed time, then prints the request rate and the
//! latency distribution. Being the same client against any server, it gives a
//! fair comparison between servers for a version no other tool on hand can
//! drive, and it measures this crate's client side as well.
//!
//! ```bash
//! cargo run --release --example bench_client -- https://localhost:8081/ 3 16 8 /tmp/bench/cert.pem
//! ```
//!
//! The arguments are the URL, the HTTP version (`1.1`, `2` or `3`), the
//! number of connections, the duration in seconds, and a PEM file to trust;
//! each after the URL has a default.

use std::sync::Arc;
use std::time::{Duration, Instant};

use soyokaze::types::{Message, Method, URL, Version};
use soyokaze::{Client, ClientConfig, Error};

/// The command line, with a default for everything after the URL.
struct Arguments {
    /// What every request asks for.
    url: URL,
    /// The version every connection speaks.
    version: Version,
    /// How many connections run at once.
    connections: usize,
    /// How long the run lasts.
    duration: Duration,
    /// A certificate to trust, for a self-signed server.
    roots: Option<Vec<u8>>,
}

impl Arguments {
    /// Reads the arguments in order.
    fn read() -> Result<Self, Box<dyn std::error::Error>> {
        let mut arguments = std::env::args().skip(1);
        let url = URL::parse(&arguments.next().ok_or("a URL is required")?)?;
        let version = match arguments.next().as_deref() {
            Some("1.1") | None => Version::V1_1,
            Some("2") => Version::V2_0,
            Some("3") => Version::V3_0,
            Some(other) => return Err(format!("unknown version {other:?}").into()),
        };
        let connections = arguments.next().and_then(|text| text.parse().ok()).unwrap_or(16);
        let duration = Duration::from_secs_f64(arguments.next().and_then(|text| text.parse().ok()).unwrap_or(8.0));
        let roots = arguments.next().map(std::fs::read).transpose()?;

        Ok(Self { url, version, connections, duration, roots })
    }
}

/// What one connection measured.
#[derive(Default)]
struct Tally {
    /// The latency of every completed request, in microseconds.
    latencies: Vec<u32>,
    /// Requests that failed.
    failures: u64,
}

impl Tally {
    /// Runs requests on one connection until `deadline`.
    async fn run(client: Arc<Client>, url: URL, deadline: Instant) -> Self {
        let mut tally = Self::default();

        while Instant::now() < deadline {
            let mut connection = match client.open(&url).await {
                Ok(connection) => connection,
                Err(_) => {
                    tally.failures += 1;
                    continue;
                }
            };

            // A connection the server has wound down (an HTTP/3 GOAWAY after
            // its request ceiling, say) is replaced rather than counted as a
            // failure, as any well-behaved client would.
            while Instant::now() < deadline && soyokaze::versions::connection::Connection::reusable(&connection) {
                let started = Instant::now();
                let request = Message::request(Method::GET, &url.target, soyokaze::versions::connection::Connection::version(&connection));

                let outcome: Result<(), Error> = async {
                    let response = client.request(&mut connection, request).await?;
                    if let Some(body) = response.body {
                        body.into_bytes().await?;
                    }
                    Ok(())
                }
                .await;

                match outcome {
                    Ok(()) => tally.latencies.push(started.elapsed().as_micros().min(u128::from(u32::MAX)) as u32),
                    Err(_) => {
                        tally.failures += 1;
                        break;
                    }
                }
            }

            soyokaze::versions::connection::Connection::close(&mut connection).await;
        }

        tally
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::read()?;

    let client = Arc::new(Client::new(ClientConfig {
        versions: vec![arguments.version],
        roots: arguments.roots.map(|pem| vec![pem]),
        cookies: false,
        hsts: false,
        ..ClientConfig::default()
    }));

    let started = Instant::now();
    let deadline = started + arguments.duration;

    let tasks: Vec<_> = (0..arguments.connections).map(|_| tokio::spawn(Tally::run(client.clone(), arguments.url.clone(), deadline))).collect();

    let mut latencies = Vec::new();
    let mut failures = 0;
    for task in tasks {
        let tally = task.await?;
        latencies.extend(tally.latencies);
        failures += tally.failures;
    }

    let elapsed = started.elapsed().as_secs_f64();
    latencies.sort_unstable();
    let percentile = |fraction: f64| latencies.get(((latencies.len() as f64 * fraction) as usize).min(latencies.len().saturating_sub(1))).copied().unwrap_or(0);

    println!(
        "{:.0} req/s  p50={}us p99={}us max={}us  ok={} failed={}",
        latencies.len() as f64 / elapsed,
        percentile(0.50),
        percentile(0.99),
        latencies.last().copied().unwrap_or(0),
        latencies.len(),
        failures
    );

    Ok(())
}
