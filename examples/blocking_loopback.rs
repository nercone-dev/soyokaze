//! The loopback example without `async`: `soyokaze::blocking` starts the
//! server and fetches from it, each call waiting for its answer.
//!
//! ```bash
//! cargo run --example blocking_loopback
//! ```

use soyokaze::blocking::{Client, Server};
use soyokaze::{PlainTextResponse, Port};

fn main() -> Result<(), soyokaze::Error> {
    let server = Server::default();
    let handle = server.serve(|_request| PlainTextResponse::new("Hello!"), &[Port::TCP(0)])?;
    let address = handle.address().expect("the server bound no address");

    let text = Client::default().get(&format!("http://{address}/")).send()?.text()?;
    println!("{text}");

    handle.close(Some(5.0))?;
    Ok(())
}
