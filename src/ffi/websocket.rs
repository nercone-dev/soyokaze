//! The WebSocket protocol, from C.
//!
//! A [`WebSocket`] comes out of `soyokaze_client_websocket`,
//! `soyokaze_connection_open_websocket`, or the `on_websocket` callback a
//! server was given, and is driven the same way whichever side produced it —
//! the same symmetry [`crate::websocket`] keeps.
//!
//! Unlike the other blocking calls in this ABI, these take no runtime
//! argument: the handle carries its runtime with it, because the server-side
//! callback runs on a thread that must not block the runtime it was born on.
//! Opcodes and close codes cross as their wire numbers.
//!
//! A socket is full duplex: a send may run on one thread while a receive
//! waits on another. Two sends, or two receives, wait for each other.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Interrupt, Slice};
use crate::types::{ConnectionID, Role};
use crate::versions::connection::Transport;
use crate::websocket::{CloseCode, Frame, Opcode, WebSocketConnection, WebSocketReader, WebSocketWriter};

/// A WebSocket connection over whichever transport its HTTP version left it,
/// as the crate types it.
pub type SocketConnection = WebSocketConnection<Box<dyn Transport>>;

/// The receiving half of a [`SocketConnection`].
pub type SocketReader = WebSocketReader<Box<dyn Transport>>;

/// The sending half of a [`SocketConnection`].
pub type SocketWriter = WebSocketWriter<Box<dyn Transport>>;

/// A WebSocket connection, over whichever transport its HTTP version left it.
///
/// Held split, so that a send and a receive can run on two threads at once:
/// the reader sits behind a lock of its own, and the writer already
/// serialises frames behind one. Every field is reached through a shared
/// reference and is safe to share between threads, so calls running side by
/// side never hold overlapping `&mut` — there is no `&mut WebSocket` anywhere
/// but in [`soyokaze_websocket_free`].
///
/// Carries the runtime handle its blocking calls are driven on, and an
/// [`Interrupt`] for each direction, so that giving up a receive leaves sends
/// working and the other way round.
pub struct WebSocket {
    /// The receiving half, one receive at a time.
    pub reader: tokio::sync::Mutex<SocketReader>,
    /// The sending half, which the reader also answers pings through.
    pub writer: SocketWriter,
    /// The identifier of the connection this came from.
    pub id: ConnectionID,
    /// The runtime the connection's I/O runs on.
    pub handle: tokio::runtime::Handle,
    /// What makes a waiting receive give up.
    pub receiving: Interrupt,
    /// What makes a waiting send give up.
    pub sending: Interrupt,
    /// The subprotocol the handshake settled on, if any.
    pub subprotocol: Option<String>,
    /// Whether the handshake agreed on permessage-deflate.
    pub deflate: bool,
}

// Calls on one handle run on several threads at once through `&WebSocket`,
// which is only sound while the whole of it is `Sync`.
const _: fn() = || {
    fn shared<T: Sync + Send>() {}
    shared::<WebSocket>();
};

impl WebSocket {
    /// A handle for `connection`, driven on `handle`, owned by the caller.
    pub fn into_raw(connection: SocketConnection, handle: tokio::runtime::Handle) -> *mut WebSocket {
        let id = connection.id();
        let subprotocol = connection.subprotocol().map(str::to_owned);
        let deflate = connection.deflate().is_some();
        let (reader, writer) = connection.split();

        Box::into_raw(Box::new(WebSocket {
            reader: tokio::sync::Mutex::new(reader),
            writer,
            id,
            handle,
            receiving: Interrupt::new(),
            sending: Interrupt::new(),
            subprotocol,
            deflate,
        }))
    }

    /// The socket, or `None` for a null handle.
    ///
    /// # Safety
    ///
    /// `socket` must either be null or be a handle that has not been freed.
    pub unsafe fn get<'a>(socket: *const WebSocket) -> Option<&'a WebSocket> {
        // SAFETY: the caller promises `socket` is null or a live handle. Only a
        // shared reference is made: every field is `Sync` (checked above), so
        // calls on several threads may hold one each.
        unsafe { socket.as_ref() }
    }

    /// Runs `work` on the socket's runtime, giving up when `interrupt` is
    /// raised.
    pub fn block_on<T>(
        &self,
        interrupt: &Interrupt,
        work: impl std::future::Future<Output = Result<T, crate::errors::Error>>,
    ) -> Result<T, crate::errors::Error> {
        crate::ffi::Runtime::block_on_handle(&self.handle, interrupt.guard(work))
    }
}

/// The subprotocol the handshake settled on (RFC 6455 §1.9), borrowed from
/// the socket, or absent when none was.
///
/// # Safety
///
/// `socket` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_subprotocol(socket: *const WebSocket) -> crate::ffi::Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle.
        crate::ffi::Slice::maybe(unsafe { WebSocket::get(socket) }.and_then(|socket| socket.subprotocol.as_deref()))
    })
}

/// Releases a [`WebSocket`], dropping the transport as it stands.
///
/// Call [`soyokaze_websocket_close`] first to run the closing handshake; a
/// freed connection simply vanishes from the peer's point of view.
///
/// # Safety
///
/// `socket` must be a handle the caller owns and has not freed, with no other
/// call on it running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_free(socket: *mut WebSocket) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(socket) }
    })
}

/// Whether the connection compresses its messages with permessage-deflate
/// (RFC 7692), as its handshake agreed.
///
/// The message calls compress and decompress on their own, and so do the
/// frame calls on the way in: a received frame's payload is handed over
/// decompressed. A frame sent with [`soyokaze_websocket_send`] goes out as
/// given, uncompressed, which RFC 7692 §6 allows for any message.
///
/// # Safety
///
/// `socket` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_deflate(socket: *const WebSocket) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle.
        unsafe { WebSocket::get(socket) }.is_some_and(|socket| socket.deflate)
    })
}

/// What this end of the connection is doing on it, as a `soyokaze_role_t`.
///
/// A client role masks its frames and a server role does not, which is the
/// difference that matters here. A null `socket` reads as
/// [`Role::UserAgent`].
///
/// # Safety
///
/// `socket` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_role(socket: *const WebSocket) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        match unsafe { WebSocket::get(socket) } {
            Some(socket) => Role::build(socket.writer.role()),
            None => Role::build(Role::UserAgent),
        }
    })
}

/// Whether the closing handshake has begun, from either end.
///
/// Safe to ask while a send or receive is running on another thread.
///
/// # Safety
///
/// As [`soyokaze_websocket_role`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_closing(socket: *const WebSocket) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        unsafe { WebSocket::get(socket) }.is_some_and(|socket| socket.writer.closing())
    })
}

/// The identifier of the connection this came from, owned by the caller.
///
/// # Safety
///
/// As [`soyokaze_websocket_role`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_id(socket: *const WebSocket) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        match unsafe { WebSocket::get(socket) } {
            Some(socket) => Buffer::new(socket.id.0.to_vec()),
            None => Buffer::EMPTY,
        }
    })
}

/// Sends one frame.
///
/// `opcode` is the wire number: `0x0` continuation, `0x1` text, `0x2` binary,
/// `0x8` close, `0x9` ping, `0xa` pong. The mask is set from the role, so the
/// caller never supplies one. May run while a receive waits on another
/// thread; a second send waits for this one, so frames never interleave.
///
/// # Safety
///
/// `socket` must be a handle that has not been freed, and `payload` must
/// either be null or point to `payload_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_send(
    socket: *mut WebSocket,
    fin: bool,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        let Some(socket) = (unsafe { WebSocket::get(socket) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(opcode) = Opcode::from_code(opcode) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `payload` is null or points to `payload_len`
        // readable octets, which outlive this call.
        let payload = unsafe { Slice::borrow(payload, payload_len) }.unwrap_or_default().to_vec();
        let frame = Frame { fin, reserved: 0, opcode, mask: None, payload: payload.into() };

        let result = socket.block_on(&socket.sending, socket.writer.send(frame));
        ErrorHandle::conclude(error, result)
    })
}

/// Receives one frame, without reassembling or answering anything.
///
/// Writes the frame's payload through `out`, its opcode through `opcode`, and
/// whether it ends its message through `fin`; `opcode` and `fin` may each be
/// null when the caller does not care. May run while a send runs on another
/// thread; a second receive waits for this one.
///
/// # Safety
///
/// `socket` must be a handle that has not been freed, `out` must be writable,
/// and `fin` and `opcode` must each either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_receive(
    socket: *mut WebSocket,
    fin: Option<&mut MaybeUninit<bool>>,
    opcode: Option<&mut MaybeUninit<u8>>,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        let Some(socket) = (unsafe { WebSocket::get(socket) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match socket.block_on(&socket.receiving, async { socket.reader.lock().await.receive().await }) {
            Ok(frame) => {
                if let Some(fin) = fin {
                    fin.write(frame.fin);
                }
                if let Some(opcode) = opcode {
                    opcode.write(frame.opcode.code());
                }
                out.write(Buffer::of(frame.payload));
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Sends a whole message as one unfragmented frame.
///
/// # Safety
///
/// As [`soyokaze_websocket_send`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_send_message(
    socket: *mut WebSocket,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the arguments are this call's own, under the same contract
        // `soyokaze_websocket_send` asks for.
        unsafe { soyokaze_websocket_send(socket, true, opcode, payload, payload_len, error) }
    })
}

/// Receives one whole message, reassembling fragments.
///
/// Control frames are dealt with along the way: a ping is answered with a
/// pong, and a close is echoed back — unless this end sent one first — and
/// then returned with an opcode of `0x8`, so the caller knows the connection
/// is finishing.
///
/// # Safety
///
/// As [`soyokaze_websocket_receive`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_receive_message(
    socket: *mut WebSocket,
    opcode: Option<&mut MaybeUninit<u8>>,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        let Some(socket) = (unsafe { WebSocket::get(socket) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match socket.block_on(&socket.receiving, async { socket.reader.lock().await.receive_message().await }) {
            Ok((received, payload)) => {
                if let Some(opcode) = opcode {
                    opcode.write(received.code());
                }
                out.write(Buffer::of(payload));
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Closes the connection, running the closing handshake.
///
/// `code` is the wire number of one of the defined close codes — 1000, 1001,
/// 1002, 1003, 1007, 1008, 1009, 1010 or 1011 — and any other number is
/// refused. The handle is left to be freed with [`soyokaze_websocket_free`].
///
/// Does nothing once the socket has been shut down — by an earlier close, or
/// because the peer broke the protocol and the library failed the
/// connection with the close code that names the fault.
///
/// Sends the close frame once any send in flight has finished, then waits —
/// for no longer than the linger timeout in all — for the peer's answer. A
/// receive running on another thread meanwhile is left to take that answer,
/// and returns it with an opcode of `0x8`; otherwise this reads it itself.
///
/// # Safety
///
/// `socket` must be a handle that has not been freed, and `reason` must
/// either be null or point to `reason_len` readable octets of UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_close(socket: *mut WebSocket, code: u16, reason: *const u8, reason_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        let Some(socket) = (unsafe { WebSocket::get(socket) }) else {
            return false;
        };

        let Some(code) = CloseCode::from_code(code) else {
            return false;
        };

        // SAFETY: the caller promises `reason` is null or points to `reason_len`
        // readable octets, which outlive this call.
        let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or_default();
        crate::ffi::Runtime::block_on_handle(&socket.handle, async {
            if socket.writer.close_state().shut_down() {
                return;
            }

            if socket.writer.send_close(code, reason).await.is_ok() {
                let linger = socket.writer.limits().linger();
                let _ = tokio::time::timeout(linger, async { socket.reader.lock().await.linger().await }).await;
            }

            socket.writer.shutdown().await;
        });
        true
    })
}

/// Makes every call waiting on the socket give up, in both directions.
///
/// As [`soyokaze_websocket_interrupt_send`] and
/// [`soyokaze_websocket_interrupt_receive`] together.
///
/// # Safety
///
/// `socket` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_interrupt(socket: *const WebSocket) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        if let Some(socket) = unsafe { WebSocket::get(socket) } {
            socket.sending.raise();
            socket.receiving.raise();
        }
    })
}

/// Makes a send waiting on the socket give up.
///
/// May be made from any thread while other calls on the socket run. The send
/// that is waiting returns [`Status::Closed`], and so does every send made
/// afterwards. A send given up part-way through a frame leaves the rest of
/// that frame to go out first, ahead of anything else, so the peer never
/// reads half a frame: [`soyokaze_websocket_close`] finishes it and then runs
/// the closing handshake. Receives carry on, and their pongs and close echo
/// still go out.
///
/// Interrupting frees nothing: the handle must still not be freed until the
/// interrupted call has returned.
///
/// # Safety
///
/// As [`soyokaze_websocket_interrupt`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_interrupt_send(socket: *const WebSocket) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        if let Some(socket) = unsafe { WebSocket::get(socket) } {
            socket.sending.raise();
        }
    })
}

/// Makes a receive waiting on the socket give up.
///
/// May be made from any thread while other calls on the socket run. The
/// receive that is waiting returns [`Status::Closed`], and so does every
/// receive made afterwards; sends carry on, and
/// [`soyokaze_websocket_close`] still runs the closing handshake. A pong or
/// close echo the receive owed and was cut off while sending is not lost: it
/// is finished, or sent, ahead of the next send or close.
///
/// Interrupting frees nothing: the handle must still not be freed until the
/// interrupted call has returned.
///
/// # Safety
///
/// As [`soyokaze_websocket_interrupt`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_interrupt_receive(socket: *const WebSocket) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        if let Some(socket) = unsafe { WebSocket::get(socket) } {
            socket.receiving.raise();
        }
    })
}

/// Whether a handshake's `Origin` is one of `origins`, compared ignoring
/// ASCII case.
///
/// `absent` decides a handshake that carries no `Origin`; one that carries
/// more than one is refused. A server answers a handshake this refuses with
/// a `403` (RFC 6455 §4.2.2, §10.2). Returns false when the arguments are not
/// usable.
///
/// # Safety
///
/// `request` must either be null or be a handle that has not been freed, and
/// `origins` must either be null — the empty list, whatever `origin_count`
/// says — or point to `origin_count` readable slices whose own pointers are
/// valid UTF-8 text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_origin_allowed(
    request: Option<&crate::types::Message>,
    origins: *const Slice,
    origin_count: usize,
    absent: bool,
) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(request) = request else {
            return false;
        };

        // SAFETY: `origins` is null or points to `origin_count` slices, as the
        // caller promises.
        let origins = unsafe { Slice::array(origins, origin_count) };

        // SAFETY: each slice points to its stated number of readable octets, as
        // the caller promises.
        let Some(allowed) = origins.iter().map(|slice| unsafe { Slice::borrow_text(slice.data, slice.len) }).collect::<Option<Vec<&str>>>() else {
            return false;
        };

        crate::websocket::Handshake::origin_allowed(&request.headers, &allowed, absent)
    })
}

/// Whether a handshake's `Origin` names the host it was sent to, as
/// [`Handshake::same_origin`] decides it, with the request's own
/// `security.secure`.
///
/// What a handler with `websocket_any_origin` set calls to keep same-origin
/// pages while it decides other origins itself. Returns false when `request`
/// is null.
///
/// [`Handshake::same_origin`]: crate::websocket::Handshake::same_origin
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_same_origin(request: Option<&crate::types::Message>) -> bool {
    crate::ffi::Guard::run(move || match request {
        Some(request) => crate::websocket::Handshake::same_origin(&request.headers, request.security.secure),
        None => false,
    })
}

/// The `403 Forbidden` that turns away a handshake from an origin that is not
/// allowed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_forbidden(request: Option<&crate::types::Message>, version: i32) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || {
        let Some(request) = request else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(crate::websocket::Handshake::forbidden(request, crate::types::Version::of(version))))
    })
}

/// The fixed string a `Sec-WebSocket-Accept` is derived with, borrowed from
/// the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_guid() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::websocket::GUID))
}

/// The one protocol version this library speaks, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_version() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::websocket::VERSION))
}

/// The token an upgrade names the protocol by, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_protocol() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::websocket::PROTOCOL))
}

/// How large a control frame's payload may be.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_maximum_control_payload() -> usize {
    crate::ffi::Guard::run(move || crate::websocket::MAXIMUM_CONTROL_PAYLOAD)
}

/// Whether an opcode names a frame at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_opcode_known(opcode: u8) -> bool {
    crate::ffi::Guard::run(move || Opcode::from_code(opcode).is_some())
}

/// Whether an opcode names a control frame, which is never fragmented.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_opcode_control(opcode: u8) -> bool {
    crate::ffi::Guard::run(move || Opcode::from_code(opcode).is_some_and(|opcode| opcode.control()))
}

/// Whether a close code names one this library knows.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_close_code_known(code: u16) -> bool {
    crate::ffi::Guard::run(move || CloseCode::from_code(code).is_some())
}

/// Whether a close code may be sent on the wire.
///
/// The codes reserved for local use — a connection that closed without one,
/// and a TLS failure — are refused, as are codes outside the ranges the
/// protocol sets aside.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_close_code_permitted(code: u16) -> bool {
    crate::ffi::Guard::run(move || CloseCode::permitted(code))
}

/// Fills `out` with cryptographically secure random octets.
///
/// Masking keys and handshake nonces both come from here. Returns whether a
/// source of randomness was reachable.
///
/// # Safety
///
/// `out` must either be null or point to `out_len` writable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_random(out: *mut u8, out_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        if out.is_null() {
            return false;
        }

        // SAFETY: `out` is not null, and the caller promises it points to `out_len`
        // writable octets nothing else reaches during this call.
        Frame::random(unsafe { std::slice::from_raw_parts_mut(out, out_len) }).is_ok()
    })
}

/// A fresh masking key: four unpredictable octets, owned by the caller.
///
/// An empty buffer with a null pointer means no randomness was reachable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_masking_key() -> Buffer {
    crate::ffi::Guard::run(move || match Frame::masking_key() {
        Ok(key) => Buffer::new(key.to_vec()),
        Err(_) => Buffer::EMPTY,
    })
}

/// Applies a masking key to a payload in place, which also removes one.
///
/// # Safety
///
/// `mask` must point to four readable octets, and `payload` must either be
/// null or point to `payload_len` writable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_apply_mask(mask: *const u8, payload: *mut u8, payload_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `mask` is null or points to `4` readable
        // octets, which outlive this call.
        let Some(mask) = (unsafe { Slice::borrow(mask, 4) }) else {
            return false;
        };

        let Ok(mask) = <[u8; 4]>::try_from(mask) else {
            return false;
        };

        if payload.is_null() {
            return false;
        }

        // SAFETY: `payload` is not null, and the caller promises it points to
        // `payload_len` writable octets nothing else reaches during this call.
        Frame::apply_mask(mask, unsafe { std::slice::from_raw_parts_mut(payload, payload_len) });
        true
    })
}

/// The head of a frame, as it sits on the wire.
///
/// The C half of [`FrameHead`], with `masked` standing for the mask being
/// present and `mask` carrying it when it is.
///
/// [`FrameHead`]: crate::websocket::FrameHead
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FrameHead {
    /// Whether this frame ends its message.
    pub fin: bool,
    /// What the frame is, as its wire number.
    pub opcode: u8,
    /// Whether a masking key is present.
    pub masked: bool,
    /// The masking key, meaningful only when `masked` is set.
    pub mask: [u8; 4],
    /// Where the payload starts, counted from the front of the frame.
    pub start: usize,
    /// How long the payload is.
    pub length: usize,
}

impl FrameHead {
    /// The C half of `head`.
    pub fn build(head: &crate::websocket::FrameHead) -> Self {
        Self {
            fin: head.fin,
            opcode: head.opcode.code(),
            masked: head.mask.is_some(),
            mask: head.mask.unwrap_or([0; 4]),
            start: head.start,
            length: head.length,
        }
    }
}

/// Reads the head of a frame, writing it through `out`.
///
/// Returns [`Status::Ok`] when a whole head was there, [`Status::Closed`] when
/// more octets are needed, and a protocol failure when the head is malformed.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_frame_head(
    data: *const u8,
    data_len: usize,
    out: Option<&mut MaybeUninit<FrameHead>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match crate::websocket::FrameHead::decode(data) {
            Ok(Some(head)) => {
                if let Some(out) = out {
                    out.write(FrameHead::build(&head));
                }

                Status::Ok
            }
            Ok(None) => ErrorHandle::incomplete(error),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Encodes one frame, owned by the caller.
///
/// A null `mask` writes an unmasked frame, which is what a server sends; a
/// client's frames must carry one.
///
/// # Safety
///
/// `payload` must either be null or point to `payload_len` readable octets,
/// and `mask` must either be null or point to four readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_frame_encode(fin: bool, opcode: u8, mask: *const u8, payload: *const u8, payload_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(opcode) = Opcode::from_code(opcode) else {
            return Buffer::EMPTY;
        };

        // SAFETY: the caller promises `mask` is null or points to `4` readable
        // octets, which outlive this call.
        let mask = match unsafe { Slice::borrow(mask, 4) } {
            Some(mask) => match <[u8; 4]>::try_from(mask) {
                Ok(mask) => Some(mask),
                Err(_) => return Buffer::EMPTY,
            },
            None => None,
        };

        // SAFETY: the caller promises `payload` is null or points to `payload_len`
        // readable octets, which outlive this call.
        let payload = unsafe { Slice::borrow(payload, payload_len) }.unwrap_or_default();
        let frame = Frame { fin, reserved: 0, opcode, mask, payload: bytes::Bytes::copy_from_slice(payload) };

        Buffer::new(frame.encode())
    })
}

/// Decodes one frame, writing its head through `out` and its unmasked payload
/// through `payload`.
///
/// Returns [`Status::Ok`] when a whole frame was there, [`Status::Closed`]
/// when more octets are needed, and a protocol failure when the frame is
/// malformed. `out`'s `start` is where the payload began and `length` how long
/// it was; the octets themselves come back in `payload`, owned by the caller.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_frame_decode(
    data: *const u8,
    data_len: usize,
    out: Option<&mut MaybeUninit<FrameHead>>,
    payload: Option<&mut MaybeUninit<Buffer>>,
    read: Option<&mut MaybeUninit<usize>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match crate::websocket::FrameHead::decode(data) {
            Ok(Some(head)) => {
                let consumed = head.start + head.length;
                if let Some(out) = out {
                    out.write(FrameHead::build(&head));
                }

                if let Some(payload) = payload {
                    let mut octets = data[head.start..consumed].to_vec();
                    if let Some(mask) = head.mask {
                        Frame::apply_mask(mask, &mut octets);
                    }
                    payload.write(Buffer::new(octets));
                }

                if let Some(read) = read {
                    read.write(consumed);
                }

                Status::Ok
            }
            Ok(None) => ErrorHandle::incomplete(error),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The `Sec-WebSocket-Accept` value for a client's `Sec-WebSocket-Key`, owned
/// by the caller.
///
/// This is not a security mechanism — it only shows the peer read the request
/// and is speaking WebSocket rather than something that stumbled onto the
/// port.
///
/// # Safety
///
/// `key` must either be null or point to `key_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_accept_key(key: *const u8, key_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `key` is null or points to `key_len` readable
        // octets, which outlive this call.
        match unsafe { Slice::borrow_text(key, key_len) } {
            Some(key) => Buffer::new(crate::websocket::Upgrade::accept_key(key).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// A fresh `Sec-WebSocket-Key`, owned by the caller.
///
/// Sixteen unpredictable octets, base64 encoded. An empty buffer with a null
/// pointer means no randomness was reachable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_nonce() -> Buffer {
    crate::ffi::Guard::run(move || match crate::websocket::Upgrade::nonce() {
        Ok(nonce) => Buffer::new(nonce.into_bytes()),
        Err(_) => Buffer::EMPTY,
    })
}

/// The HTTP/1.1 upgrade request that opens a WebSocket.
///
/// # Safety
///
/// `host`, `target` and `key` must point to their stated number of readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_upgrade_request(
    host: *const u8,
    host_len: usize,
    target: *const u8,
    target_len: usize,
    key: *const u8,
    key_len: usize,
    version: i32,
) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets; `target` is null or points to `target_len` readable
        // octets; `key` is null or points to `key_len` readable octets; all of
        // which outlive this call.
        let (Some(host), Some(target), Some(key)) =
            (unsafe { Slice::borrow_text(host, host_len) }, unsafe { Slice::borrow_text(target, target_len) }, unsafe { Slice::borrow_text(key, key_len) })
        else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(crate::websocket::Upgrade::request(host, target, key, crate::types::Version::of(version))))
    })
}

/// The `101 Switching Protocols` that accepts an upgrade.
///
/// # Safety
///
/// `key` must point to `key_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_upgrade_response(key: *const u8, key_len: usize, version: i32) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `key` is null or points to `key_len` readable
        // octets, which outlive this call.
        let Some(key) = (unsafe { Slice::borrow_text(key, key_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(crate::websocket::Upgrade::response(key, crate::types::Version::of(version))))
    })
}

/// Checks an upgrade request, handing back the key it carried.
///
/// The key comes back through `key`, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_verify_upgrade_request(
    request: Option<&crate::types::Message>,
    key: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(request) = request else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match crate::websocket::Upgrade::verify_request(request) {
            Ok(accepted) => {
                if let Some(key) = key {
                    key.write(Buffer::new(accepted.into_bytes()));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Checks the response to an upgrade request against the key that was sent.
///
/// # Safety
///
/// `response` must either be null or be a handle that has not been freed, and
/// `key` must point to `key_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_verify_upgrade_response(
    response: Option<&crate::types::Message>,
    key: *const u8,
    key_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `key` is null or points to `key_len` readable
        // octets, which outlive this call.
        let (Some(response), Some(key)) = (response, unsafe { Slice::borrow_text(key, key_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // The request builders here offer no subprotocol, so the answer may
        // select none (RFC 6455 §4.1).
        let result = crate::websocket::Upgrade::verify_response(response, key, &[]).map(|_| ());
        ErrorHandle::conclude(error, result)
    })
}

/// The extended CONNECT request that opens a WebSocket over HTTP/2 or HTTP/3.
///
/// # Safety
///
/// `authority` and `target` must point to their stated number of readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_connect_request(
    authority: *const u8,
    authority_len: usize,
    target: *const u8,
    target_len: usize,
    version: i32,
) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `authority` is null or points to
        // `authority_len` readable octets; `target` is null or points to
        // `target_len` readable octets; all of which outlive this call.
        let (Some(authority), Some(target)) = (unsafe { Slice::borrow_text(authority, authority_len) }, unsafe { Slice::borrow_text(target, target_len) })
        else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(crate::websocket::Connect::request(authority, target, crate::types::Version::of(version))))
    })
}

/// The `200 OK` that accepts an extended CONNECT.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_connect_response(version: i32) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(crate::websocket::Connect::response(crate::types::Version::of(version)))))
}

/// Checks an extended CONNECT request.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_verify_connect_request(
    request: Option<&crate::types::Message>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(request) = request else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = crate::websocket::Connect::verify_request(request);
        ErrorHandle::conclude(error, result)
    })
}

/// Checks the response to an extended CONNECT.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_verify_connect_response(
    response: Option<&crate::types::Message>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(response) = response else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = crate::websocket::Connect::verify_response(response, &[]).map(|_| ());
        ErrorHandle::conclude(error, result)
    })
}

/// Whether a request is asking to open a WebSocket at all.
///
/// True for both shapes the handshake takes: the HTTP/1.1 upgrade and the
/// extended CONNECT above it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_requested(request: Option<&crate::types::Message>) -> bool {
    crate::ffi::Guard::run(move || request.is_some_and(crate::websocket::Handshake::requested))
}

/// Checks a handshake request, whichever shape it takes.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_verify(request: Option<&crate::types::Message>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(request) = request else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = crate::websocket::Handshake::verify(request);
        ErrorHandle::conclude(error, result)
    })
}

/// The response that turns a handshake away.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_refusal(request: Option<&crate::types::Message>, version: i32) -> *mut crate::types::Message {
    crate::ffi::Guard::run(move || {
        let Some(request) = request else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(crate::websocket::Handshake::refusal(request, crate::types::Version::of(version))))
    })
}

/// Whether a comma-separated field carries a token, matched
/// case-insensitively.
///
/// # Safety
///
/// `headers` must either be null or be a section that has not been freed, and
/// `name` and `token` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_token_present(
    headers: Option<&crate::types::Headers>,
    name: *const u8,
    name_len: usize,
    token: *const u8,
    token_len: usize,
) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `token` is null or points to `token_len` readable
        // octets; all of which outlive this call.
        let (Some(headers), Some(name), Some(token)) =
            (headers, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(token, token_len) })
        else {
            return false;
        };

        crate::websocket::Handshake::token_present(headers, name, token)
    })
}

/// What one WebSocket connection may spend on the peer's behalf.
///
/// The C half of [`WebSocketLimits`], field for field but for its
/// `origins`, which a C server leaves at the same-origin default or turns
/// off with `soyokaze_handler_t.websocket_any_origin` (and then checks itself
/// with [`soyokaze_websocket_origin_allowed`]), and its `subprotocols`, which the
/// C handshake functions do not offer or select. Derived from a [`Limits`] when a
/// connection is built, so a caller sets these through that rather than here.
///
/// A view, read and never passed in, so it carries the Rust values as they
/// are: a timeout of zero waits forever, as in the crate.
///
/// [`WebSocketLimits`]: crate::websocket::WebSocketLimits
/// [`Limits`]: crate::ffi::types::Limits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WebSocketLimits {
    /// How large one reassembled message may grow.
    pub max_message_size: u64,
    /// How many fragments one message may arrive in.
    pub websocket_max_fragments: u32,
    /// How long to wait for the peer's close frame after sending one.
    pub websocket_linger_timeout: f64,
    /// How long one read may take.
    pub read_timeout: f64,
    /// How long one write may take.
    pub write_timeout: f64,
    /// How many octets one read asks the transport for.
    pub read_chunk_size: u64,
    /// How much of a drained buffer is kept for reuse.
    pub idle_capacity: u64,
    /// Whether permessage-deflate is offered and accepted. Added after 0.9.0.
    pub websocket_deflate: bool,
    /// Whether the compression window is given up between messages. Added
    /// after 0.9.0.
    pub websocket_deflate_no_context_takeover: bool,
    /// The DEFLATE level messages are compressed at. Added after 0.9.0.
    pub deflate_level: u32,
}

impl WebSocketLimits {
    /// The C half of `limits`.
    pub fn build(limits: &crate::websocket::WebSocketLimits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            websocket_max_fragments: limits.websocket_max_fragments,
            websocket_linger_timeout: limits.websocket_linger_timeout,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            read_chunk_size: limits.read_chunk_size,
            idle_capacity: limits.idle_capacity,
            websocket_deflate: limits.websocket_deflate,
            websocket_deflate_no_context_takeover: limits.websocket_deflate_no_context_takeover,
            deflate_level: limits.deflate_level,
        }
    }
}

/// The limits a WebSocket connection takes when nothing narrows them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_limits_default() -> WebSocketLimits {
    crate::ffi::Guard::run(move || WebSocketLimits::build(&crate::websocket::WebSocketLimits::default()))
}

/// The limits a [`Limits`] narrows a WebSocket connection to.
///
/// [`Limits`]: crate::ffi::types::Limits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_websocket_limits_of(limits: Option<&crate::ffi::types::Limits>) -> WebSocketLimits {
    crate::ffi::Guard::run(move || WebSocketLimits::build(&crate::websocket::WebSocketLimits::from(crate::ffi::types::Limits::parse_or_default(limits))))
}

/// The limits this connection is running under.
///
/// # Safety
///
/// `socket` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_websocket_limits(socket: *const WebSocket) -> WebSocketLimits {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle; every call
        // reaches it only shared, and each half sits behind its own lock.
        match unsafe { WebSocket::get(socket) } {
            Some(socket) => WebSocketLimits::build(&socket.writer.limits()),
            None => WebSocketLimits::build(&crate::websocket::WebSocketLimits::default()),
        }
    })
}
