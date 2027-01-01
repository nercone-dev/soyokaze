//! The HTTP/1.x parser, as a peer reaches it: one start line, one field
//! section, a whole message read off a transport by a connection of either
//! role.

use std::pin::Pin;
use std::task::{Context, Poll};

use soyokaze::types::{ConnectionID, Limits, Message, Method, Role, Version};
use soyokaze::versions::connection::Connection;
use soyokaze::versions::h1::{self, H1Connection};

pub fn check(data: &[u8]) {
    start_line(data);
    field_block(data);
    message(data, Role::Origin);
    message(data, Role::UserAgent);
}

/// A start line either parses, or is refused with one of the statuses a
/// server answers it with (RFC 9112 §3, RFC 9110 §15.5.1, §15.6.2, §15.6.6).
pub fn start_line(data: &[u8]) {
    let line = data.split(|octet| *octet == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);

    if h1::StartLine::parse_bytes(line).is_err() {
        let status = h1::StartLine::error_status_bytes(line);
        assert!(matches!(status, 400 | 501 | 505), "a refused start line was answered {status}");
    }
}

/// Every field a block parses into has a token for a name and a value with no
/// CR, LF or NUL (RFC 9110 §5.1, §5.5).
pub fn field_block(data: &[u8]) {
    let Ok(headers) = h1::Field::parse_block(data, 64) else {
        return;
    };

    for (name, value) in headers.iter() {
        assert!(!name.is_empty(), "a field parsed with an empty name");
        assert!(name.bytes().all(|octet| octet.is_ascii_graphic() && !b"\"(),/:;<=>?@[\\]{}".contains(&octet)), "field name {name:?} is not a token");
        assert!(!value.bytes().any(|octet| matches!(octet, b'\r' | b'\n' | 0)), "field value {value:?} carries CR, LF or NUL");
    }
}

/// Reads one message, and its body, off a transport that holds `data` and
/// then ends; whatever comes of it, nothing panics, and a message that comes
/// back is of the kind the role receives.
pub fn message(data: &[u8], role: Role) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("a runtime");

    runtime.block_on(async {
        let limits = Limits {
            read_timeout: 1.0,
            write_timeout: 1.0,
            receive_timeout: 1.0,
            send_timeout: 1.0,
            max_message_size: 64 * 1024,
            max_message_body_size: 16 * 1024,
            max_decompressed_body_size: 64 * 1024,
            ..Limits::default()
        };
        let transport = Scripted { input: data.to_vec(), offset: 0 };
        let mut connection = H1Connection::new(transport, role, ConnectionID(bytes::Bytes::from_static(b"fuzz")), limits);

        if role.is_client() {
            // RFC 9112 §9.3: a response answers a request, so one is asked first.
            let mut request = Message::request(Method::GET, "/", Version::V1_1);
            request.headers.set("host", "fuzz.test");
            if connection.send(request).await.is_err() {
                return;
            }
        }

        let Ok(mut received) = connection.receive().await else {
            return;
        };

        match role.is_server() {
            true => assert!(received.is_request(), "a server received something other than a request"),
            false => assert!(received.is_response(), "a client received something other than a response"),
        }

        let _ = received.collect_body(16 * 1024).await;
    });
}

/// A transport that hands over a fixed input and then ends, and takes
/// whatever is written to it.
pub struct Scripted {
    pub input: Vec<u8>,
    pub offset: usize,
}

impl tokio::io::AsyncRead for Scripted {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let rest = &self.input[self.offset..];
        let count = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Scripted {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
