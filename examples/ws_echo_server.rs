//! A WebSocket echo server, for conformance suites such as Autobahn.
//!
//! Every message is sent back as it arrived. The message ceiling is raised to
//! 64 MiB, since the suite's own cases go up to 16 MiB.
//!
//! ```bash
//! cargo run --release --example ws_echo_server -- 9001
//! ```

use soyokaze::models::{Limits, Port};
use soyokaze::protocol::base::Transport;
use soyokaze::websocket::{CloseCode, WebSocketConnection, WebSocketLimits};
use soyokaze::{Handler, Server};

/// Echoes every message back.
struct Echo;

impl Handler for Echo {
    fn websocket_limits(&self) -> WebSocketLimits {
        Limits { max_message_size: 64 << 20, ws_max_fragments: u32::MAX, ..Limits::default() }.into()
    }

    async fn on_websocket(&self, mut socket: WebSocketConnection<Box<dyn Transport>>) {
        while let Ok((opcode, payload)) = socket.receive_message().await {
            if opcode == soyokaze::websocket::Opcode::Close || socket.send_message(opcode, payload).await.is_err() {
                break;
            }
        }

        socket.close(CloseCode::Normal, "").await;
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
