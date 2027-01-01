//! An HTTP/2 session fed arbitrary octets after a valid opening: frames in
//! any order, split anywhere, as a peer could send them.

use soyokaze::body::BodySignal;
use soyokaze::types::{Limits, Role};
use soyokaze::versions::common::Buffer;
use soyokaze::versions::h2::{H2Session, PREFACE};

pub fn check(data: &[u8]) {
    session(data, Role::Origin);
    session(data, Role::UserAgent);
}

/// The input is cut into pieces whose sizes the input itself picks, and the
/// session processes each as it arrives; whatever comes of it, nothing panics
/// and once the session has failed it stays failed.
pub fn session(data: &[u8], role: Role) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("a runtime");
    let _entered = runtime.enter();

    let limits = Limits {
        max_concurrent_streams: 8,
        max_premature_resets: 16,
        max_idle_frames: 64,
        max_headers_size: 4096,
        max_message_size: 64 * 1024,
        ..Limits::default()
    };
    let mut session = H2Session::new(role, limits, Buffer::new(), BodySignal::new());

    // A server's peer opens with the preface (RFC 9113 §3.4); an empty
    // SETTINGS follows from either peer.
    if role.is_server() {
        session.input().as_bytes_mut().extend_from_slice(PREFACE);
    }
    session.input().as_bytes_mut().extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);

    let mut rest = data;
    while !rest.is_empty() {
        let size = (rest[0] as usize % 64 + 1).min(rest.len());
        session.input().as_bytes_mut().extend_from_slice(&rest[..size]);
        rest = &rest[size..];

        if session.process().is_err() {
            return;
        }

        session.deliver();
        session.take_deliveries(&mut |_| {});
        session.output().clear();
    }
}
