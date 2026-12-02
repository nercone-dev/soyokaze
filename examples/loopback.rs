//! A server and a client in one process, talking over loopback TCP.
//!
//! Needs no network access and no certificate, so it is the fastest way to
//! see a request cross the whole stack:
//!
//! ```bash
//! cargo run --example loopback
//! ```

use soyokaze::{Client, PlainTextResponse, Port, Request, Response, Server};

/// Answers every request with a greeting taken from its path.
///
/// A handler is an ordinary async function: it takes the request and returns
/// the response, and the server frames it in whichever version the
/// connection negotiated.
async fn greet(request: Request) -> Response {
    let name = request.path().trim_start_matches('/');
    let name = if name.is_empty() { "World" } else { name };

    PlainTextResponse::new(format!("Hello, {name}!"))
}

#[tokio::main]
async fn main() -> Result<(), soyokaze::Error> {
    // A port of zero lets the kernel choose one, so the example names none.
    let server = Server::default();
    let handle = server.serve(greet, &[Port::TCP(0)]).await?;
    let address = handle.address().expect("the server bound no address");

    let client = Client::default();

    for path in ["/", "/soyokaze"] {
        let mut response = client.get(&format!("http://{address}{path}")).await?;
        let text = response.text().await?;
        println!("{path} -> {} {text}", response.status_code);
    }

    handle.close(Some(5.0)).await;
    Ok(())
}
