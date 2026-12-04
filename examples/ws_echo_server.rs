//! A WebSocket echo server, for conformance suites such as Autobahn.
//!
//! Every message is sent back as it arrived. The message ceiling is raised to
//! 64 MiB, since the suite's own cases go up to 16 MiB, and
//! `permessage-deflate` is turned on, for the suite's compression cases.
//!
//! ```bash
//! cargo run --release --example ws_echo_server -- 9001
//! ```

use soyokaze::websocket::{CloseCode, WebSocketLimits};
use soyokaze::{Handler, Limits, Port, Request, Response, Server, WebSocketConnection};

/// Echoes every message back.
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_websocket(&self, _request: &Request) -> bool {
        true
    }

    fn websocket_limits(&self) -> WebSocketLimits {
        Limits { max_message_size: 64 << 20, websocket_max_fragments: u32::MAX, websocket_deflate: true, ..Limits::default() }.into()
    }

    async fn on_websocket(&self, websocket: WebSocketConnection, _request: Request) {
        let mut websocket = websocket;

        while let Ok(Some(message)) = websocket.read().await {
            if websocket.write(message).await.is_err() {
                break;
            }
        }

        websocket.close(CloseCode::Normal, "").await;
    }
}

#[tokio::main]
async fn main() -> Result<(), soyokaze::Error> {
    let port = std::env::args().nth(1).and_then(|text| text.parse().ok()).unwrap_or(9001);

    let handle = Server::default().serve(Echo, &[Port::TCP(port)]).await?;
    println!("echoing on {:?}", handle.addresses());

    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    handle.close(Some(1.0)).await;
    Ok(())
}
