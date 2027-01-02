//! The C ABI over [`crate::capsule`] and [`crate::connectudp`]: capsules,
//! URI templates, and UDP proxying tunnels from either end (RFC 9297,
//! RFC 9298).
//!
//! A session and a request carry the runtime they came from, as a
//! WebSocket does, so their calls take none and may be made from a server
//! callback.

use std::mem::MaybeUninit;

use crate::api::client::Client;
use crate::capsule::{Capsule, CapsuleProtocol, CapsuleReader};
use crate::connectudp::{UDPForwarder, UDPProxyPolicy, UDPProxyRequest, UDPProxySession, UDPTarget, UDPTemplate};
use crate::errors::Error;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Interrupt, Owned, Runtime, Slice};
use crate::forwarded::IPNetwork;
use crate::types::{Headers, Message};

/// The capsule `kind` carrying `value`, encoded; empty when the type or the
/// length is past what a variable-length integer holds, since no capsule is
/// empty on the wire. Free with `soyokaze_buffer_free`.
///
/// # Safety
///
/// `value` must be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_capsule_encode(kind: u64, value: *const u8, value_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let value = unsafe { Slice::borrow(value, value_len) }.unwrap_or_default();
        Capsule { kind, value: bytes::Bytes::copy_from_slice(value) }.encode().map_or(Buffer::EMPTY, Buffer::new)
    })
}

/// Reads the capsule at the start of `data`: its type into `*kind`, its
/// value into `*value` (a view into `data`), and how many octets it took
/// into `*read`.
///
/// Returns `SOYOKAZE_CLOSED` when `data` holds no whole capsule yet, and
/// `SOYOKAZE_LIMIT` for one longer than `max_capsule_size`, type and length
/// included, which is checked as soon as its length has arrived.
///
/// # Safety
///
/// `data` must be null or point to `data_len` readable octets, and `kind`,
/// `value` and `read` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_capsule_decode(
    data: *const u8,
    data_len: usize,
    max_capsule_size: u64,
    kind: Option<&mut MaybeUninit<u64>>,
    value: Option<&mut MaybeUninit<Slice>>,
    read: Option<&mut MaybeUninit<usize>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(kind), Some(value), Some(read)) = (kind, value, read) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();

        // The type and the length are laid out as an HTTP/3 frame's are (RFC
        // 9297 §3.2). Only this capsule is copied, not everything after it.
        let first = &data[..crate::versions::h3::frames::FrameHeader::span(data)];

        let mut reader = CapsuleReader::new(max_capsule_size);
        reader.feed(first);
        match reader.next_capsule() {
            Ok(Some(capsule)) => {
                let taken = first.len() - reader.buffered();
                let start = taken - capsule.value.len();
                kind.write(capsule.kind);
                value.write(Slice::new(&data[start..taken]));
                read.write(taken);
                Status::Ok
            }
            Ok(None) => ErrorHandle::refuse(error, Status::Closed),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Whether `headers` say the stream carries capsules: a `Capsule-Protocol`
/// of `?1` (RFC 9297 §3.4). False for a null `headers`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_capsule_protocol_present(headers: Option<&Headers>) -> bool {
    crate::ffi::Guard::run(move || headers.is_some_and(CapsuleProtocol::present))
}

/// Says in `headers` that the stream carries capsules.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_capsule_protocol_announce(headers: Option<&mut Headers>) {
    crate::ffi::Guard::run(move || {
        if let Some(headers) = headers {
            CapsuleProtocol::announce(headers);
        }
    })
}

/// The path template a server reads requests against unless given another:
/// [`UDPTemplate::DEFAULT_PATH`]. Static.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_template_default() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(UDPTemplate::DEFAULT_PATH))
}

/// `template` with `host` and `port` put in: [`UDPTemplate::expand`].
///
/// # Safety
///
/// `template` and `host` must be null or point to as many readable octets
/// as their lengths say, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_template_expand(
    template: *const u8,
    template_len: usize,
    host: *const u8,
    host_len: usize,
    port: u16,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises both are null or point to as many
        // readable octets as their lengths say.
        let (Some(template), Some(host), Some(out)) =
            (unsafe { Slice::borrow_text(template, template_len) }, unsafe { Slice::borrow_text(host, host_len) }, out)
        else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = UDPTemplate::new(template).and_then(|template| Ok(template.expand(&UDPTarget::new(host, port)?)));
        ErrorHandle::complete(out, error, result.map(|expanded| Buffer::new(expanded.into_bytes())))
    })
}

/// The target a request's `target` (its path and query) names under
/// `template`: [`UDPTemplate::matches`]. False when the template is not one
/// or the request does not fit it; otherwise the host goes into `*host`
/// (free with `soyokaze_buffer_free`) and the port into `*port`.
///
/// # Safety
///
/// `template` and `target` must be null or point to as many readable octets
/// as their lengths say, and `host` and `port` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_template_match(
    template: *const u8,
    template_len: usize,
    target: *const u8,
    target_len: usize,
    host: Option<&mut MaybeUninit<Buffer>>,
    port: Option<&mut MaybeUninit<u16>>,
) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises both are null or point to as many
        // readable octets as their lengths say.
        let (Some(template), Some(target), Some(host), Some(port)) =
            (unsafe { Slice::borrow_text(template, template_len) }, unsafe { Slice::borrow_text(target, target_len) }, host, port)
        else {
            return false;
        };

        match UDPTemplate::new(template).ok().and_then(|template| template.matches(target)) {
            Some(matched) => {
                host.write(Buffer::new(matched.host.into_bytes()));
                port.write(matched.port);
                true
            }
            None => false,
        }
    })
}

/// An open UDP proxying tunnel, from either end, with the runtime it runs on.
pub struct UDPSession {
    /// The tunnel.
    pub session: UDPProxySession,
    /// The runtime its I/O runs on.
    pub handle: tokio::runtime::Handle,
    /// What makes a waiting send give up.
    pub sending: Interrupt,
    /// What makes a waiting receive give up. Apart from `sending`, as a
    /// [`WebSocket`]'s are, so giving up on one direction leaves the other.
    ///
    /// [`WebSocket`]: crate::ffi::websocket::WebSocket
    pub receiving: Interrupt,
    /// What makes a close stop waiting for the peer and end the tunnel where
    /// it stands. Not raised for one direction, which the close still has to
    /// end properly.
    pub closing: Interrupt,
}

impl UDPSession {
    /// A handle for `session`, driven on `handle`, owned by the caller.
    pub fn into_raw(session: UDPProxySession, handle: tokio::runtime::Handle) -> *mut UDPSession {
        Box::into_raw(Box::new(Self { session, handle, sending: Interrupt::new(), receiving: Interrupt::new(), closing: Interrupt::new() }))
    }

    /// Runs `work` on the session's runtime until it is done or `interrupt`,
    /// one of the session's own, is raised.
    pub fn block_on<T>(&self, interrupt: &Interrupt, work: impl std::future::Future<Output = Result<T, Error>>) -> Result<T, Error> {
        Runtime::block_on_handle(&self.handle, interrupt.guard(work))
    }
}

/// Opens a tunnel through the proxy `template` names, for UDP to `host` and
/// `port`: [`crate::Client::udp_proxy`]. The session carries `runtime` with
/// it, which must outlive it.
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed,
/// `template` and `host` null or as many readable octets as their lengths
/// say, and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_udp_proxy(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    template: *const u8,
    template_len: usize,
    host: *const u8,
    host_len: usize,
    port: u16,
    out: Option<&mut MaybeUninit<*mut UDPSession>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises both are null or point to as many
        // readable octets as their lengths say.
        let (Some(runtime), Some(client), Some(template), Some(host), Some(out)) =
            (runtime, client, unsafe { Slice::borrow_text(template, template_len) }, unsafe { Slice::borrow_text(host, host_len) }, out)
        else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(client.udp_proxy(template, host, port));
        ErrorHandle::complete(out, error, result.map(|session| UDPSession::into_raw(session, runtime.0.handle().clone())))
    })
}

/// Sends one UDP payload: [`UDPProxySession::send`].
///
/// # Safety
///
/// `session` must be a live handle, and `data` null or `data_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_session_send(
    session: Option<&UDPSession>,
    data: *const u8,
    data_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to
        // `data_len` readable octets; an empty payload may come as null.
        let data = if data_len == 0 { Some(&[][..]) } else { unsafe { Slice::borrow(data, data_len) } };
        let (Some(session), Some(data)) = (session, data) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match session.block_on(&session.sending, session.session.send(data)) {
            Ok(()) => Status::Ok,
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// The next UDP payload into `*out` (free with `soyokaze_buffer_free`):
/// [`UDPProxySession::receive`]. Returns `SOYOKAZE_CLOSED` once the tunnel
/// has closed, and `SOYOKAZE_TIMEOUT` when nothing came within `timeout`
/// seconds (0 waits for ever); a timed-out wait loses nothing.
///
/// # Safety
///
/// `session` must be a live handle and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_session_receive(
    session: Option<&UDPSession>,
    timeout: f64,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(session), Some(out)) = (session, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        if timeout.is_nan() || timeout < 0.0 {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        let received = session.block_on(&session.receiving, async {
            let receiving = session.session.receive();
            if timeout > 0.0 {
                let limit = std::time::Duration::try_from_secs_f64(timeout).unwrap_or(std::time::Duration::MAX);
                tokio::time::timeout(limit, receiving).await.map_err(|_| Error::Timeout("no UDP payload arrived in time".into()))?
            } else {
                receiving.await
            }
        });

        match received {
            Ok(Some(payload)) => {
                out.write(Buffer::of(payload));
                Status::Ok
            }
            Ok(None) => ErrorHandle::refuse(error, Status::Closed),
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Closes the tunnel in this direction: [`UDPProxySession::close`].
///
/// Works after either direction was interrupted. A capsule the stream has
/// taken part of is finished first, which waits for the peer to read; once
/// [`soyokaze_udp_session_interrupt`] is called, before this or meanwhile, the
/// tunnel is ended at once instead ([`UDPProxySession::abort`]), and this
/// returns `SOYOKAZE_CLOSED`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_close(session: Option<&UDPSession>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(session) = session else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        let result = session.block_on(&session.closing, session.session.close());
        if session.closing.raised() {
            Runtime::block_on_handle(&session.handle, session.session.abort());
        }
        ErrorHandle::conclude(error, result)
    })
}

/// Makes a send, receive or close waiting on `session` give up with
/// `SOYOKAZE_CLOSED`, and every later one; callable from any thread. The
/// session is then fit only to be closed and freed, once the interrupted call
/// returns.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_interrupt(session: Option<&UDPSession>) {
    crate::ffi::Guard::run(move || {
        if let Some(session) = session {
            session.sending.raise();
            session.receiving.raise();
            session.closing.raise();
        }
    })
}

/// [`soyokaze_udp_session_interrupt`] for the sends alone: receiving and
/// closing carry on.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_interrupt_send(session: Option<&UDPSession>) {
    crate::ffi::Guard::run(move || {
        if let Some(session) = session {
            session.sending.raise();
        }
    })
}

/// [`soyokaze_udp_session_interrupt`] for the receives alone: sending and
/// closing carry on.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_interrupt_receive(session: Option<&UDPSession>) {
    crate::ffi::Guard::run(move || {
        if let Some(session) = session {
            session.receiving.raise();
        }
    })
}

/// The host the session relays to. Borrowed from the session.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_host(session: Option<&UDPSession>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(session.map(|session| session.session.target().host.as_str())))
}

/// The port the session relays to; 0 for a null `session`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_port(session: Option<&UDPSession>) -> u16 {
    crate::ffi::Guard::run(move || session.map_or(0, |session| session.session.target().port))
}

/// Whether payloads may travel in QUIC DATAGRAM frames: the tunnel runs over
/// HTTP/3.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_session_unreliable(session: Option<&UDPSession>) -> bool {
    crate::ffi::Guard::run(move || session.is_some_and(|session| session.session.unreliable()))
}

/// Releases a session, closing its tunnel.
///
/// # Safety
///
/// `session` must be null or a handle the caller owns, with no call on it
/// still running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_session_free(session: *mut UDPSession) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `session` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        if let Some(session) = unsafe { Owned::from_raw(session) }.take() {
            let _entered = session.handle.enter();
            drop(session);
        }
    })
}

/// A request for a UDP proxying tunnel a server holds while the handler
/// decides, with the runtime it came on.
pub struct UDPRequest {
    /// The request; taken once answered.
    pub request: Option<UDPProxyRequest>,
    /// The runtime its connection runs on.
    pub handle: tokio::runtime::Handle,
}

impl UDPRequest {
    /// A handle for `request`, owned by the caller.
    pub fn into_raw(request: UDPProxyRequest, handle: tokio::runtime::Handle) -> *mut UDPRequest {
        Box::into_raw(Box::new(Self { request: Some(request), handle }))
    }

    /// Takes the handle back, and the request out of it.
    ///
    /// # Safety
    ///
    /// `handle` must be null or a live handle the caller owns.
    unsafe fn take(handle: *mut UDPRequest) -> Option<(UDPProxyRequest, tokio::runtime::Handle)> {
        // SAFETY: as the caller promises.
        let mut owned = unsafe { Owned::from_raw(handle) }.take()?;
        Some((owned.request.take()?, owned.handle.clone()))
    }
}

impl Drop for UDPRequest {
    /// Refuses a request left unanswered with `500`, on its own runtime.
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            let _entered = self.handle.enter();
            drop(request);
        }
    }
}

/// The request itself, borrowed from `request` for its fields and its
/// client; null for a null `request`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_request_message(request: Option<&UDPRequest>) -> *const Message {
    crate::ffi::Guard::run(move || request.and_then(|request| request.request.as_ref()).map_or(std::ptr::null(), |request| request.request() as *const Message))
}

/// The host the client wants its UDP relayed to. Borrowed from `request`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_request_host(request: Option<&UDPRequest>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(request.and_then(|request| request.request.as_ref()).map(|request| request.target().host.as_str())))
}

/// The port the client wants its UDP relayed to; 0 for a null `request`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_request_port(request: Option<&UDPRequest>) -> u16 {
    crate::ffi::Guard::run(move || request.and_then(|request| request.request.as_ref()).map_or(0, |request| request.target().port))
}

/// Accepts the request and opens the tunnel: [`UDPProxyRequest::accept`].
/// `request` is consumed whether this succeeds or not.
///
/// # Safety
///
/// `request` must be null or a live handle the caller owns, and `out`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_request_accept(
    request: *mut UDPRequest,
    out: Option<&mut MaybeUninit<*mut UDPSession>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `request` is null or a live handle it
        // owns, which is taken back here.
        let Some((request, handle)) = (unsafe { UDPRequest::take(request) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        // Consumed all the same: dropped inside the runtime, so it is
        // refused with `500` as an unanswered request is.
        let Some(out) = out else {
            let _entered = handle.enter();
            drop(request);
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = Runtime::block_on_handle(&handle, request.accept());
        ErrorHandle::complete(out, error, result.map(|session| UDPSession::into_raw(session, handle)))
    })
}

/// Refuses the request with `status_code`, which should be a 4xx or 5xx:
/// [`UDPProxyRequest::refuse`]. `request` is consumed.
///
/// # Safety
///
/// `request` must be null or a live handle the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_request_refuse(request: *mut UDPRequest, status_code: u16, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `request` is null or a live handle it
        // owns, which is taken back here.
        let Some((request, handle)) = (unsafe { UDPRequest::take(request) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        if !(400..=599).contains(&status_code) {
            let _entered = handle.enter();
            drop(request);
            return ErrorHandle::refuse_with(error, Status::Invalid, "a refusal takes a 4xx or 5xx status");
        }

        match Runtime::block_on_handle(&handle, request.refuse(status_code)) {
            Ok(()) => Status::Ok,
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Releases a request left unanswered, refusing it with `500`.
///
/// # Safety
///
/// `request` must be null or a live handle the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_request_free(request: *mut UDPRequest) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `request` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(request) }
    })
}

/// A policy that permits nothing: [`UDPProxyPolicy::default`]. Free with
/// [`soyokaze_udp_policy_free`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_policy_new() -> *mut UDPProxyPolicy {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(UDPProxyPolicy::default())))
}

/// A policy that permits every address outside the internal ranges:
/// [`UDPProxyPolicy::internet`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_policy_internet() -> *mut UDPProxyPolicy {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(UDPProxyPolicy::internet())))
}

/// Adds the network `network` (an address, or an address with a `/prefix`)
/// to what the policy permits, or with `deny` to what it never does. False
/// when the network does not parse.
///
/// # Safety
///
/// `network` must be null or `network_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_policy_add(policy: Option<&mut UDPProxyPolicy>, deny: bool, network: *const u8, network_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `network` is null or points to
        // `network_len` readable octets.
        let (Some(policy), Some(network)) = (policy, unsafe { Slice::borrow_text(network, network_len) }) else {
            return false;
        };
        let Ok(network) = IPNetwork::parse(network) else {
            return false;
        };

        if deny {
            policy.deny.push(network);
        } else {
            policy.allow.push(network);
        }
        true
    })
}

/// Sets whether an address in an internal range may be permitted at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_policy_set_allow_internal(policy: Option<&mut UDPProxyPolicy>, allow_internal: bool) {
    crate::ffi::Guard::run(move || {
        if let Some(policy) = policy {
            policy.allow_internal = allow_internal;
        }
    })
}

/// Whether the policy permits the address `address`, given as text. False
/// for one that does not parse.
///
/// # Safety
///
/// `address` must be null or `address_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_policy_permits(policy: Option<&UDPProxyPolicy>, address: *const u8, address_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `address` is null or points to
        // `address_len` readable octets.
        let (Some(policy), Some(address)) = (policy, unsafe { Slice::borrow_text(address, address_len) }) else {
            return false;
        };
        address.parse().is_ok_and(|address| policy.permits(address))
    })
}

/// Whether `address`, given as text, is in one of the internal ranges a
/// policy holds back: [`UDPProxyPolicy::internal`]. False for one that does
/// not parse.
///
/// # Safety
///
/// `address` must be null or `address_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_address_internal(address: *const u8, address_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `address` is null or points to
        // `address_len` readable octets.
        unsafe { Slice::borrow_text(address, address_len) }.and_then(|address| address.parse().ok()).is_some_and(UDPProxyPolicy::internal)
    })
}

/// Releases a policy.
///
/// # Safety
///
/// `policy` must be null or a handle the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_policy_free(policy: *mut UDPProxyPolicy) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `policy` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(policy) }
    })
}

/// A forwarder that relays only where a copy of `policy` permits, and
/// closes a relay idle for `idle_timeout` seconds (0 takes
/// [`UDPForwarder::IDLE_TIMEOUT`]; a negative value, infinity, or one too
/// large for a timer waits for ever). Null for a null `policy` or a NaN
/// `idle_timeout`. Free with [`soyokaze_udp_forwarder_free`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_udp_forwarder_new(policy: Option<&UDPProxyPolicy>, idle_timeout: f64) -> *mut UDPForwarder {
    crate::ffi::Guard::run(move || {
        let Some(policy) = policy else {
            return std::ptr::null_mut();
        };
        if idle_timeout.is_nan() {
            return std::ptr::null_mut();
        }

        let mut forwarder = UDPForwarder::new(policy.clone());
        if idle_timeout < 0.0 || idle_timeout.is_infinite() {
            forwarder.idle_timeout = 0.0;
        } else if idle_timeout > 0.0 {
            forwarder.idle_timeout = idle_timeout;
        }
        Box::into_raw(Box::new(forwarder))
    })
}

/// Answers `request` by relaying to its target within the forwarder's
/// policy, blocking until the relay ends: [`UDPForwarder::serve`].
/// `request` is consumed.
///
/// # Safety
///
/// `forwarder` must be a live handle, and `request` null or a live handle
/// the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_forwarder_serve(
    forwarder: Option<&UDPForwarder>,
    request: *mut UDPRequest,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `request` is null or a live handle it
        // owns, which is taken back here.
        let Some((request, handle)) = (unsafe { UDPRequest::take(request) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };
        // Consumed all the same: dropped inside the runtime, so it is
        // refused with `500` as an unanswered request is.
        let Some(forwarder) = forwarder else {
            let _entered = handle.enter();
            drop(request);
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Runtime::block_on_handle(&handle, forwarder.serve(request)) {
            Ok(()) => Status::Ok,
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Releases a forwarder.
///
/// # Safety
///
/// `forwarder` must be null or a handle the caller owns, with no serve on
/// it still running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_udp_forwarder_free(forwarder: *mut UDPForwarder) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `forwarder` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(forwarder) }
    })
}
