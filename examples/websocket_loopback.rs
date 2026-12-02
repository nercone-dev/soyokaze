//! A WebSocket echo server and a client, in one process over loopback TCP.
//!
//! Needs no network access and no certificate:
//!
//! ```bash
//! cargo run --example websocket_loopback
//! ```

use soyokaze::websocket::CloseCode;
use soyokaze::{Client, Handler, Port, Request, Response, Server, WebSocketConnection};

/// Echoes every WebSocket message back, and answers plain requests with 404.
struct Echo;

impl Handler for Echo {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_websocket(&self, request: &Request) -> bool {
        request.path() == "/echo"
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
    let server = Server::default();
    let handle = server.serve(Echo, &[Port::TCP(0)]).await?;
    let address = handle.address().expect("the server bound no address");

    let client = Client::default();
    let mut websocket = client.websocket(&format!("ws://{address}/echo")).await?;

    for message in ["hello", "soyokaze"] {
        websocket.write(message).await?;
        println!("{:?}", websocket.read().await?);
    }

    websocket.close(CloseCode::Normal, "").await;
    handle.close(Some(5.0)).await;
    Ok(())
}
