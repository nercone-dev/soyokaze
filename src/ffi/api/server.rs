//! Binding ports and answering requests, from C.
//!
//! [`soyokaze_server_serve`] binds every port and returns as soon as they are
//! bound; the accept loops keep running on the runtime.
//! [`soyokaze_server_run`] spreads the same work across worker threads, each
//! with its own runtime, the way [`Server::run`] does. Both take a
//! [`HandlerCallbacks`], the C form of the [`Handler`] trait: each request is
//! handed to its [`OnRequest`] callback, each WebSocket upgrade to
//! [`AcceptWebSocket`], and each accepted WebSocket to [`OnWebSocket`].

use std::mem::MaybeUninit;

use crate::api::cluster::Cluster;
use crate::api::server::{Handler, Server, ServerHandle, Shutdown};
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::hsts::HSTSPolicy;
use crate::ffi::tls::TLSConfig;
use crate::ffi::types::Limits;
use crate::ffi::types::Port;
use crate::ffi::websocket::WebSocket;
use crate::ffi::{CallbackSlots, Double, Owned, SendPtr};
use crate::ffi::{Runtime, Slice};
use crate::tls::{ECHKeys, Identity};
use crate::types::{Message, Request, Response, Version};

/// Answers one request.
///
/// Called with whatever `context` [`soyokaze_server_serve`] was given, and with
/// a request the callback takes ownership of — it frees the handle with
/// `soyokaze_message_free`, or hands it back as the response. The response it
/// returns is taken over by the library, which frees it once sent.
///
/// Returning null answers with a bare `500`. The callback runs on its own
/// blocking thread, so it may block and may make blocking `soyokaze_` calls;
/// the connection it belongs to waits, but the rest keep running.
pub type OnRequest = extern "C" fn(context: *mut std::ffi::c_void, request: *mut Message) -> *mut Message;

/// Runs one accepted WebSocket to completion.
///
/// Called with whatever `context` the handler carries, with a socket the
/// callback takes ownership of — it drives it with the `soyokaze_websocket_`
/// calls and frees it with `soyokaze_websocket_free` — and with the request
/// that asked for it, which the callback takes ownership of as well and frees
/// with `soyokaze_message_free`. The callback runs on its own blocking
/// thread, so it may block as long as the connection lives.
pub type OnWebSocket = extern "C" fn(context: *mut std::ffi::c_void, socket: *mut WebSocket, request: *mut Message);

/// Decides whether to accept a WebSocket upgrade.
///
/// Called with whatever `context` the handler carries, and with the request
/// asking for it, borrowed for the length of the call. Returning `true`
/// accepts it and hands the socket to [`OnWebSocket`]; `false` hands the
/// request to [`OnRequest`] like any other. Runs on a blocking thread.
pub type AcceptWebSocket = extern "C" fn(context: *mut std::ffi::c_void, request: *const Message) -> bool;

/// Runs one connection to completion, in place of the default loop: the C
/// form of [`Handler::on_connection`].
///
/// Called with whatever `context` the handler carries, and with a
/// connection the callback takes ownership of: it reads requests with
/// `soyokaze_connection_receive`, answers each with
/// `soyokaze_connection_send` (on HTTP/2 and HTTP/3 with the request's
/// stream set on the response), may tunnel one with
/// `soyokaze_connection_tunnel`, and closes and frees it with
/// `soyokaze_connection_close` and `soyokaze_connection_free`. The callback
/// runs on its own blocking thread, so it may block for as long as the
/// connection lives; the server closing is seen through
/// `soyokaze_server_handle_signal`, and a connection still running when the
/// close times out is interrupted.
pub type OnConnection = extern "C" fn(context: *mut std::ffi::c_void, connection: *mut crate::ffi::api::client::ConnectionHandle);

/// Decides whether to take on a request to proxy UDP (RFC 9298).
///
/// Called with whatever `context` the handler carries, and with the request,
/// borrowed for the call. Returning `true` hands it to [`OnUDPProxy`];
/// `false` hands it to [`OnRequest`] like any other. Runs on a blocking
/// thread.
pub type AcceptUDPProxy = extern "C" fn(context: *mut std::ffi::c_void, request: *const Message) -> bool;

/// Answers one request to proxy UDP that [`AcceptUDPProxy`] took on, its
/// target already read against the handler's template.
///
/// Called with whatever `context` the handler carries, and with a request
/// the callback takes ownership of: it accepts it with
/// `soyokaze_udp_request_accept` and relays the session however it likes,
/// hands it to `soyokaze_udp_forwarder_serve`, or refuses it with
/// `soyokaze_udp_request_refuse`; one freed unanswered is refused with
/// `500`. Runs on its own blocking thread for as long as it likes.
pub type OnUDPProxy = extern "C" fn(context: *mut std::ffi::c_void, request: *mut crate::ffi::connectudp::UDPRequest);

/// A server's handler, from C: the counterpart of the [`Handler`] trait,
/// one callback per method.
///
/// `on_request` is required. `accept_websocket` and `on_websocket` go
/// together: with both, each upgrade is offered to `accept_websocket`, and
/// one it accepts is run by `on_websocket`; with either null, no upgrade is
/// ever accepted and every request goes to `on_request` — the same default a
/// Rust handler has. `context` is handed back untouched on every call, which
/// is how a C caller reaches its own state; it is reached from more than one
/// thread at a time.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HandlerCallbacks {
    /// What every callback is given alongside its argument.
    pub context: *mut std::ffi::c_void,
    /// Answers each request.
    pub on_request: Option<OnRequest>,
    /// Decides whether to accept each WebSocket upgrade.
    pub accept_websocket: Option<AcceptWebSocket>,
    /// Runs each accepted WebSocket.
    pub on_websocket: Option<OnWebSocket>,
    /// Whether an upgrade from any `Origin` reaches `accept_websocket`.
    ///
    /// False, the default, answers `403 Forbidden` to every handshake whose
    /// `Origin` is not the host it was sent to, even one `accept_websocket`
    /// accepted, as [`Origins::SAME_ORIGIN`] does for a Rust handler. True
    /// leaves the origin to `accept_websocket`, which then checks it with
    /// [`soyokaze_websocket_origin_allowed`] or
    /// [`soyokaze_websocket_same_origin`]. Named for turning the check off so
    /// that zero keeps the default.
    ///
    /// [`Origins::SAME_ORIGIN`]: crate::websocket::Origins::SAME_ORIGIN
    /// [`soyokaze_websocket_origin_allowed`]: crate::ffi::websocket::soyokaze_websocket_origin_allowed
    /// [`soyokaze_websocket_same_origin`]: crate::ffi::websocket::soyokaze_websocket_same_origin
    pub websocket_any_origin: bool,
    /// Runs each connection itself, in place of the default loop; null, the
    /// default, keeps the loop, which hands requests to `on_request`. Added
    /// after 0.8.1.
    pub on_connection: Option<OnConnection>,
    /// Decides whether to take on each request to proxy UDP. With both this
    /// and `on_udp_proxy`, each is offered here; with either null, none is
    /// taken on and every one goes to `on_request`. Added after 0.8.1.
    pub accept_udp_proxy: Option<AcceptUDPProxy>,
    /// Answers each request to proxy UDP that was taken on. Added after
    /// 0.8.1.
    pub on_udp_proxy: Option<OnUDPProxy>,
    /// The URI template, from its path on, a request to proxy UDP is read
    /// against; absent (a null `data`) takes the default,
    /// `soyokaze_udp_template_default`. Copied when the server starts.
    /// Added after 0.8.1.
    pub udp_proxy_template: Slice,
}

/// A [`Handler`] that answers through the callbacks of a
/// [`HandlerCallbacks`].
pub struct CallbackHandler {
    /// The callback each request is handed to.
    pub on_request: OnRequest,
    /// The callbacks that accept and run WebSockets, when both were given.
    pub websocket: Option<(AcceptWebSocket, OnWebSocket)>,
    /// What the callbacks are given alongside their argument.
    pub context: *mut std::ffi::c_void,
    /// The ceilings an accepted WebSocket holds itself to.
    pub limits: crate::websocket::WebSocketLimits,
    /// How many of this server's callbacks are queued or running.
    pub callbacks: std::sync::Arc<CallbackCount>,
    /// The callback each connection is handed to instead of the default
    /// loop, when there is one.
    pub on_connection: Option<OnConnection>,
    /// The callbacks that take on and answer requests to proxy UDP, when
    /// both were given.
    pub udp_proxy: Option<(AcceptUDPProxy, OnUDPProxy)>,
    /// The template requests to proxy UDP are read against.
    pub udp_proxy_template: crate::connectudp::UDPTemplate,
    /// The ceilings an accepted UDP proxying tunnel holds itself to.
    pub udp_proxy_limits: crate::types::Limits,
    /// Which blocking threads the callbacks may hold.
    pub slots: std::sync::Arc<CallbackSlots>,
}

impl CallbackHandler {
    /// Runs `callback` on a blocking thread, once there is a slot for it, and
    /// hands back what it returned.
    ///
    /// `None` when it was never called, since the server has closed and its
    /// count is sealed or its runtime is shutting down; what `callback` holds
    /// is then dropped.
    pub async fn call<T: Send + 'static>(&self, callback: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let slot = self.slots.acquire().await?;
        // Counted only once it has its slot, with nothing awaited between
        // that and the queue: a callback waiting its turn goes with its
        // connection when the server closes.
        let counted = InFlight::enter(&self.callbacks)?;

        tokio::task::spawn_blocking(move || {
            let _held = (slot, counted);
            callback()
        })
        .await
        .ok()
    }

    /// The handler a C caller's callbacks describe, or `None` when
    /// `callbacks` is null, names no `on_request`, or carries a
    /// `udp_proxy_template` that is not UTF-8 or not a template.
    ///
    /// # Safety
    ///
    /// `callbacks` must either be null or point to a readable
    /// [`HandlerCallbacks`].
    pub unsafe fn of(callbacks: *const HandlerCallbacks, message: crate::types::Limits, count: &std::sync::Arc<CallbackCount>) -> Option<Self> {
        // SAFETY: the caller promises `callbacks` is null or points to a
        // readable `HandlerCallbacks`.
        let callbacks = unsafe { callbacks.as_ref() }?;
        let mut limits: crate::websocket::WebSocketLimits = message.into();

        let udp_proxy_template = if callbacks.udp_proxy_template.is_absent() {
            crate::connectudp::UDPTemplate::default()
        } else {
            // SAFETY: the caller promises the struct is readable, and with it
            // the slice it carries.
            let text = unsafe { Slice::borrow_text(callbacks.udp_proxy_template.data, callbacks.udp_proxy_template.len) }?;
            crate::connectudp::UDPTemplate::new(text).ok()?
        };

        if callbacks.websocket_any_origin {
            limits.origins = None;
        }

        Some(Self {
            on_request: callbacks.on_request?,
            websocket: callbacks.accept_websocket.zip(callbacks.on_websocket),
            context: callbacks.context,
            limits,
            callbacks: std::sync::Arc::clone(count),
            on_connection: callbacks.on_connection,
            udp_proxy: callbacks.accept_udp_proxy.zip(callbacks.on_udp_proxy),
            udp_proxy_template,
            udp_proxy_limits: message,
            slots: CallbackSlots::new(CallbackSlots::BLOCKING_THREADS),
        })
    }
}

// SAFETY: the only field that is not `Send` is `context`, which the C caller
// handed to a server knowing it is reached from many threads (see
// `HandlerCallbacks`); the library never dereferences it, only passes it back.
unsafe impl Send for CallbackHandler {}
// SAFETY: as for `Send`: the handler is only read, and `context` is only passed
// back to the C caller's callbacks, which accept it from any thread.
unsafe impl Sync for CallbackHandler {}

/// How many callbacks of one server, its observer's included, are queued or
/// running.
///
/// Every [`CallbackHandler`] and [`CountedObserver`] counts into one, which
/// the handle a server is served or run under shares, and which a caller can
/// take a reference to that outlives the handle
/// ([`soyokaze_server_handle_callbacks`], [`soyokaze_cluster_callbacks`]): a
/// close under a deadline returns while callbacks may still run, and only
/// once this server's count is zero can the caller free what they call into —
/// without waiting for every other server in the process to go quiet too.
///
/// The close seals the count before it returns. From then on it only falls:
/// a connection the close gave up on may still be part way through a step,
/// and a callback it would have made next is not made. That is what makes a
/// zero read after the close final.
///
/// [`soyokaze_cluster_callbacks`]: crate::ffi::api::cluster::soyokaze_cluster_callbacks
#[derive(Default)]
pub struct CallbackCount(std::sync::atomic::AtomicUsize);

impl CallbackCount {
    /// The bit of the count that says it is sealed.
    const SEALED: usize = 1 << (usize::BITS - 1);

    /// A count of zero.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// How many callbacks are counted now.
    pub fn get(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst) & !Self::SEALED
    }

    /// Lets no further callback be counted, and so none be called.
    pub fn seal(&self) {
        self.0.fetch_or(Self::SEALED, std::sync::atomic::Ordering::SeqCst);
    }

    /// Seals the count and blocks the calling thread until it is zero: for a
    /// server that failed to start, whose caller is never told of a count to
    /// watch.
    pub fn drain(&self) {
        self.seal();
        while self.get() != 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Hands a reference to C, to be released with
    /// [`soyokaze_callback_count_free`].
    pub fn into_raw(count: &std::sync::Arc<Self>) -> *mut Self {
        std::sync::Arc::into_raw(std::sync::Arc::clone(count)).cast_mut()
    }
}

/// One callback that has been handed to a blocking thread and has not yet
/// come back, counted for as long as this is held.
///
/// The count is taken before the callback is queued and given back once it
/// has returned to Rust — or once it is dropped without having run, when the
/// runtime it was queued on shuts down first — so it covers a callback from
/// the moment nothing can stop it being called to the moment the C function
/// has wholly returned. It is counted twice: in its server's
/// [`CallbackCount`], and in the process-wide total that
/// [`soyokaze_server_callbacks_in_flight`] reports.
pub struct InFlight(std::sync::Arc<CallbackCount>);

impl InFlight {
    /// How many callbacks, across every server in the process, are counted.
    pub fn count() -> &'static std::sync::atomic::AtomicUsize {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        &COUNT
    }

    /// Counts one more callback of the server `server` counts, until the
    /// result is dropped. `None`, and the callback must not be called, once
    /// the count is sealed.
    pub fn enter(server: &std::sync::Arc<CallbackCount>) -> Option<Self> {
        let open = |count: usize| (count & CallbackCount::SEALED == 0).then_some(count + 1);
        server.0.try_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, open).ok()?;
        Self::count().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(Self(std::sync::Arc::clone(server)))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        Self::count().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many server callbacks are queued or running, across every server in
/// the process.
///
/// A callback is counted from just before it is queued on a blocking thread
/// until the C function has returned. Prefer the count of one server
/// ([`soyokaze_server_handle_callbacks`]), which lets that server's callbacks
/// go while others are busy.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_callbacks_in_flight() -> usize {
    crate::ffi::Guard::run(move || InFlight::count().load(std::sync::atomic::Ordering::SeqCst))
}

/// How many callbacks the server `count` belongs to has queued or running.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_callback_count_in_flight(count: Option<&CallbackCount>) -> usize {
    crate::ffi::Guard::run(move || count.map_or(0, CallbackCount::get))
}

/// Lets no further callback of the server `count` belongs to start.
///
/// What a close does as it returns, for a caller whose callbacks are about to
/// become unusable while the server still runs: a language binding whose
/// interpreter is ending, most of all. The server goes on accepting, and
/// answers what it would have asked a callback about as though the callback
/// had failed. Callbacks queued or running already are not stopped;
/// [`soyokaze_callback_count_in_flight`] says when the last has returned, and
/// a zero read after this is final. There is no undoing it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_callback_count_seal(count: Option<&CallbackCount>) {
    crate::ffi::Guard::run(move || {
        if let Some(count) = count {
            count.seal();
        }
    })
}

/// Releases a reference to a [`CallbackCount`].
///
/// # Safety
///
/// `count` must either be null or come from
/// [`soyokaze_server_handle_callbacks`] or `soyokaze_cluster_callbacks` and
/// not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_callback_count_free(count: *mut CallbackCount) {
    crate::ffi::Guard::run(move || {
        if !count.is_null() {
            // SAFETY: `count` is not null, and the caller promises it came from
            // `Arc::into_raw` in `soyokaze_server_handle_callbacks` or
            // `soyokaze_cluster_callbacks` and is released once, here.
            drop(unsafe { std::sync::Arc::from_raw(count.cast_const()) });
        }
    })
}

impl HandlerCallbacks {
    /// A handler with no callbacks, to fill in: `on_request` must be set
    /// before it is served.
    pub const DEFAULT: Self = Self {
        context: std::ptr::null_mut(),
        on_request: None,
        accept_websocket: None,
        on_websocket: None,
        on_connection: None,
        websocket_any_origin: false,
        accept_udp_proxy: None,
        on_udp_proxy: None,
        udp_proxy_template: Slice::ABSENT,
    };
}

/// A handler with every field at its default — no context, no callbacks, the
/// same-origin WebSocket check on — to fill in rather than writing the struct
/// out positionally, so a field added later keeps its default.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_handler_default() -> HandlerCallbacks {
    crate::ffi::Guard::run(move || HandlerCallbacks::DEFAULT)
}

/// The signal a server gives its connections when it starts closing:
/// [`ServerHandle::signal`], freed with [`soyokaze_shutdown_free`]. It stays
/// valid after the handle is closed, so a callback can hold one and ask it
/// whether to wind down. Null when `handle` is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_signal(handle: Option<&CountedServerHandle>) -> *mut Shutdown {
    crate::ffi::Guard::run(move || handle.map_or(std::ptr::null_mut(), |handle| Box::into_raw(Box::new(handle.handle.signal()))))
}

/// Whether the server the signal came from has started closing:
/// [`Shutdown::signalled`]. False for a null `shutdown`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_shutdown_signalled(shutdown: Option<&Shutdown>) -> bool {
    crate::ffi::Guard::run(move || shutdown.is_some_and(Shutdown::signalled))
}

/// Releases a signal from [`soyokaze_server_handle_signal`] or
/// `soyokaze_cluster_signal`.
///
/// # Safety
///
/// `shutdown` must either be null or be one the caller owns and has not
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_shutdown_free(shutdown: *mut Shutdown) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `shutdown` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(shutdown) }
    })
}

/// A running server, as [`soyokaze_server_serve`] hands it out: the core
/// [`ServerHandle`] and the count of its callbacks.
pub struct CountedServerHandle {
    /// The server.
    pub handle: ServerHandle,
    /// How many of its callbacks are queued or running.
    pub callbacks: std::sync::Arc<CallbackCount>,
}

/// A reference to the count of `handle`'s callbacks, which stays valid after
/// the handle is closed. Freed with [`soyokaze_callback_count_free`]; null
/// when `handle` is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_callbacks(handle: Option<&CountedServerHandle>) -> *mut CallbackCount {
    crate::ffi::Guard::run(move || handle.map_or(std::ptr::null_mut(), |handle| CallbackCount::into_raw(&handle.callbacks)))
}

impl Handler for CallbackHandler {
    /// Hands the request to `on_request` on a blocking thread, and takes the
    /// message it returns as the response; a null, or a message that is not
    /// a response, answers with a bare `500`.
    async fn on_request(&self, request: Request) -> Response {
        let callback = self.on_request;
        // The request and the answer travel as `Owned`: the callback runs on a
        // blocking thread, which nothing can cancel, so either side of it may
        // be dropped instead of reached — the closure, by a runtime shutting
        // down before it ran; the answer, by a server wound down under a
        // deadline while it ran — and what is dropped is then freed.
        let context = SendPtr(self.context);
        let request = Owned::new(Message::from(request));

        let answered = self
            .call(move || {
                let (context, request) = (context, request);
                // SAFETY: `OnRequest` returns null or a message handle the
                // library made, which the callback hands over, so it is owned
                // by no one else.
                unsafe { Owned::from_raw(callback(context.0, request.into_raw())) }
            })
            .await;

        answered.and_then(Owned::take).and_then(|message| Response::try_from(message).ok()).unwrap_or_else(|| Response::new(500))
    }

    /// Asks `accept_websocket` on a blocking thread, with a copy of the
    /// request's head that the callback borrows for the call.
    async fn accept_websocket(&self, request: &Request) -> bool {
        let Some((accept, _)) = self.websocket else {
            return false;
        };

        // The callback reads the copy through the message calls, some of
        // which take a mutable pointer; the copy is the call's alone.
        let mut copy = Message::request(request.method, request.target.clone(), request.version);
        copy.headers = request.headers.clone();
        copy.client = request.client;
        copy.connection_id = request.connection_id.clone();
        copy.security = request.security.clone();

        let context = SendPtr(self.context);

        self.call(move || {
            let context = context;
            accept(context.0, &mut copy as *mut Message as *const Message)
        })
        .await
        .unwrap_or(false)
    }

    async fn on_websocket(&self, socket: crate::websocket::WebSocketConnection, request: Request) {
        let Some((_, callback)) = self.websocket else {
            let mut socket = socket;
            socket.close(crate::websocket::CloseCode::InternalError, "WebSocket is not configured").await;
            return;
        };

        // As in `on_request`: a closure that never runs frees both handles.
        let handle = tokio::runtime::Handle::current();
        // SAFETY: `WebSocket::into_raw` has just boxed the socket, and nothing
        // else holds the pointer.
        let socket = unsafe { Owned::from_raw(WebSocket::into_raw(socket, handle)) };
        let request = Owned::new(Message::from(request));
        let context = SendPtr(self.context);

        self.call(move || {
            let (context, socket, request) = (context, socket, request);
            callback(context.0, socket.into_raw(), request.into_raw())
        })
        .await;
    }

    fn websocket_limits(&self) -> crate::websocket::WebSocketLimits {
        self.limits
    }

    /// Asks `accept_udp_proxy` on a blocking thread, with a copy of the
    /// request's head that the callback borrows for the call.
    async fn accept_udp_proxy(&self, request: &Request) -> bool {
        let Some((accept, _)) = self.udp_proxy else {
            return false;
        };

        let mut copy = Message::request(request.method, request.target.clone(), request.version);
        copy.headers = request.headers.clone();
        copy.client = request.client;
        copy.connection_id = request.connection_id.clone();
        copy.security = request.security.clone();

        let context = SendPtr(self.context);

        self.call(move || {
            let context = context;
            accept(context.0, &mut copy as *mut Message as *const Message)
        })
        .await
        .unwrap_or(false)
    }

    fn udp_proxy_template(&self) -> crate::connectudp::UDPTemplate {
        self.udp_proxy_template.clone()
    }

    fn udp_proxy_limits(&self) -> crate::types::Limits {
        self.udp_proxy_limits
    }

    async fn on_udp_proxy(&self, proxy: crate::connectudp::UDPProxyRequest) {
        let Some((_, callback)) = self.udp_proxy else {
            let _ = proxy.refuse(501).await;
            return;
        };

        // As in `on_request`: a closure that never runs frees the handle,
        // which refuses the request.
        let handle = tokio::runtime::Handle::current();
        // SAFETY: `UDPRequest::into_raw` has just boxed the request, and
        // nothing else holds the pointer.
        let request = unsafe { Owned::from_raw(crate::ffi::connectudp::UDPRequest::into_raw(proxy, handle)) };
        let context = SendPtr(self.context);

        self.call(move || {
            let (context, request) = (context, request);
            callback(context.0, request.into_raw())
        })
        .await;
    }

    /// Hands the connection to `on_connection` on a blocking thread, or runs
    /// the default loop when there is none.
    async fn on_connection(self: std::sync::Arc<Self>, connection: crate::versions::connection::AnyConnection) {
        let Some(callback) = self.on_connection else {
            crate::api::server::Exchange::run(self, connection).await;
            return;
        };

        // As in `on_request`: a closure that never runs frees the handle.
        // SAFETY: `ConnectionHandle::into_raw` has just boxed the connection,
        // and nothing else holds the pointer.
        let connection = unsafe { Owned::from_raw(crate::ffi::api::client::ConnectionHandle::into_raw(connection)) };
        let context = SendPtr(self.context);

        self.call(move || {
            let (context, connection) = (context, connection);
            callback(context.0, connection.into_raw())
        })
        .await;
    }
}

/// What a server tells an observer, borrowed for the length of one call to
/// [`OnEvent`]: [`ServerEvent`](crate::api::observer::ServerEvent), flattened.
#[repr(C)]
pub struct ServerEvent {
    /// `1` a connection opened, `2` it closed, `3` a request started, `4` it
    /// finished: [`EventKind`](crate::api::observer::EventKind).
    pub kind: i32,
    /// The connection's identifier.
    pub connection_id: Slice,
    /// The peer's address and port as text; absent when it has none.
    pub client: Slice,
    /// The connection's version.
    pub version: Version,
    /// The request's stream, or -1.
    pub stream_id: i64,
    /// The request's method as a `soyokaze_method_t`, or -1.
    pub method: i32,
    /// The request's target; absent for a connection event.
    pub target: Slice,
    /// The final status sent, or 0.
    pub status_code: i32,
    /// The octets of request body that arrived.
    pub request_bytes: u64,
    /// The octets of response body sent, or -1 when none was.
    pub response_bytes: i64,
    /// In seconds, how long the connection or the exchange lasted.
    pub duration: f64,
    /// Why the exchange failed; absent when it did not.
    pub error: Slice,
    /// The request's method as written, whichever it is (the name of a
    /// `SOYOKAZE_METHOD_OTHER` included); absent for a connection event.
    /// Appended after 0.9.0.
    pub method_name: Slice,
}

/// Takes one [`ServerEvent`], borrowed for the call. Called on the
/// connection's own thread, so it must return quickly and must not block.
pub type OnEvent = extern "C" fn(context: *mut std::ffi::c_void, event: *const ServerEvent);

/// An observer, from C: the counterpart of the
/// [`Observer`](crate::api::observer::Observer) trait. A null `on_event`, the
/// default, observes nothing and costs nothing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Observer {
    /// What `on_event` is given alongside each event; reached from many
    /// threads at once.
    pub context: *mut std::ffi::c_void,
    /// Takes each event.
    pub on_event: Option<OnEvent>,
}

/// An [`Observer`](crate::api::observer::Observer) that hands each event to
/// a C callback.
pub struct CallbackObserver {
    context: *mut std::ffi::c_void,
    on_event: OnEvent,
}

// SAFETY: `context` is only passed back to the C caller's callback, which the
// caller promised accepts it from any thread (see `Observer`).
unsafe impl Send for CallbackObserver {}
// SAFETY: as for `Send`; nothing is read through `context`.
unsafe impl Sync for CallbackObserver {}

impl crate::api::observer::Observer for CallbackObserver {
    fn on_event(&self, event: &crate::api::observer::ServerEvent) {
        let client = event.client.map(|client| client.to_string());
        let error = event.error.as_deref();
        let method = event.method;

        let flat = ServerEvent {
            kind: event.kind as i32,
            connection_id: Slice::new(&event.connection_id.0),
            client: Slice::maybe(client.as_deref()),
            version: event.version,
            stream_id: event.stream_id.map_or(-1, |stream_id| i64::try_from(stream_id.0).unwrap_or(i64::MAX)),
            method: event.method.map_or(-1, |method| method.code()),
            target: Slice::maybe(event.target.as_ref().map(|target| target.as_bytes())),
            status_code: event.status_code.map_or(0, i32::from),
            request_bytes: event.request_bytes,
            response_bytes: event.response_bytes.map_or(-1, |octets| i64::try_from(octets).unwrap_or(i64::MAX)),
            duration: event.duration,
            error: Slice::maybe(error),
            method_name: Slice::maybe(method.as_ref().map(|method| method.as_str())),
        };

        (self.on_event)(self.context, &flat);
    }
}

/// An observer whose calls count among a server's callbacks, and stop once
/// the count is sealed: what a server is served or run with in place of the
/// observer it was configured with.
pub struct CountedObserver {
    /// Who is told.
    pub observer: std::sync::Arc<dyn crate::api::observer::Observer>,
    /// The count of the server it observes.
    pub callbacks: std::sync::Arc<CallbackCount>,
}

impl CountedObserver {
    /// A copy of `server` whose observer, if it has one, counts into
    /// `callbacks`. The copy shares what a [`Server`]'s clones share, so
    /// reloading either reaches both.
    pub fn over(server: &Server, callbacks: &std::sync::Arc<CallbackCount>) -> Server {
        let mut server = server.clone();
        server.config.observer = server.config.observer.take().map(|observer| -> std::sync::Arc<dyn crate::api::observer::Observer> {
            std::sync::Arc::new(Self { observer, callbacks: std::sync::Arc::clone(callbacks) })
        });
        server
    }
}

impl crate::api::observer::Observer for CountedObserver {
    fn on_event(&self, event: &crate::api::observer::ServerEvent) {
        if let Some(_counted) = InFlight::enter(&self.callbacks) {
            self.observer.on_event(event);
        }
    }
}

/// An identity served for one server name, from C: a
/// [`NamedIdentity`](crate::tls::NamedIdentity). The identity is borrowed,
/// and copied by whatever it is passed to.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NamedIdentity {
    /// The server name, or a `*.` wildcard of one.
    pub name: Slice,
    /// What is served for it.
    pub identity: *const Identity,
}

impl NamedIdentity {
    /// The identities `names` stands for.
    ///
    /// `None` when an entry's name is not text or its identity is null.
    ///
    /// # Safety
    ///
    /// `names` must either be null or point to `count` readable entries,
    /// each naming readable octets and a live identity.
    pub unsafe fn read_all(names: *const Self, count: usize) -> Option<Vec<crate::tls::NamedIdentity>> {
        // SAFETY: the caller promises `names` is null or points to `count`
        // readable entries.
        let names = unsafe { Slice::array(names, count) };
        names
            .iter()
            .map(|named| {
                // SAFETY: the caller promises each name points to its stated
                // number of readable octets and each identity is live.
                let (name, identity) = unsafe { (Slice::borrow_text(named.name.data, named.name.len)?, named.identity.as_ref()?) };
                Some(crate::tls::NamedIdentity::new(name, identity.clone()))
            })
            .collect()
    }
}

/// Replaces the identities a server presents while it runs:
/// [`Server::reload`]. Handshakes that start afterwards, on every port and
/// every worker of a server served or run from this handle, see the new
/// identities; connections already established keep theirs.
///
/// `identity` is borrowed and may be null; `names` holds `name_count`
/// entries and may be null.
///
/// # Safety
///
/// `server` must be a handle that has not been freed, `identity` must be
/// null or a live handle, and `names` must be null or point to
/// `name_count` readable entries whose own pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_reload(
    server: Option<&Server>,
    identity: *const Identity,
    names: *const NamedIdentity,
    name_count: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(server) = server else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `names` is null or points to
        // `name_count` valid entries.
        let Some(names) = (unsafe { NamedIdentity::read_all(names, name_count) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `identity` is null or a live handle.
        let identity = unsafe { identity.as_ref() }.cloned();
        ErrorHandle::conclude(error, server.reload(identity, names))
    })
}

/// Sends an informational (1xx) response ahead of the final one to
/// `request`, a request handed to `on_request`:
/// [`Request::send_interim`]. `response` is consumed. `*sent` says whether
/// it went out: false for an HTTP/1.0 request, and for one that did not come
/// from a server's default loop. Blocks until it has been written; call it
/// only from inside the callback.
///
/// # Safety
///
/// `runtime` and `request` must be handles that have not been freed,
/// `response` must be a message handle the caller owns, and `sent` must be
/// null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_send_interim(
    runtime: Option<&crate::ffi::Runtime>,
    request: Option<&Message>,
    response: *mut Message,
    sent: Option<&mut MaybeUninit<bool>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `response` is null or a message handle
        // from `Box::into_raw` that it hands over here.
        let response = unsafe { Owned::from_raw(response) }.take();

        let (Some(runtime), Some(request), Some(response)) = (runtime, request, response) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let response = match Response::try_from(response) {
            Ok(response) => response,
            Err(failure) => return ErrorHandle::fail(error, &failure),
        };

        let result = match &request.interim {
            Some(interim) => runtime.block_on(interim.send(response)).map(|()| true),
            None => Ok(false),
        };

        match result {
            Ok(went) => {
                if let Some(sent) = sent {
                    sent.write(went);
                }
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// One sliding-window rate limit.
///
/// The C half of one [`ServerLimits::max_connection_rate`] entry.
///
/// [`ServerLimits::max_connection_rate`]: crate::api::server::ServerLimits::max_connection_rate
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rate {
    /// The window, in seconds.
    pub period: f64,
    /// How many connections one address may open within it.
    pub count: u32,
}

/// The limits a server applies on top of the per-message [`Limits`].
///
/// The C half of [`ServerLimits`], field for field.
///
/// [`ServerLimits`]: crate::api::server::ServerLimits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerLimits {
    /// The limits each connection holds itself to.
    pub message: Limits,

    /// The listen backlog for a TCP socket, and the number of connections a
    /// QUIC port holds before they are accepted.
    pub backlog: u32,
    /// The number of connections that may be open at once. 4096 in
    /// [`soyokaze_server_limits_default`]; zero is unbounded.
    pub max_connections: u32,
    /// The number of connections one address may have open. 256 in
    /// [`soyokaze_server_limits_default`]; zero is unbounded.
    pub max_connections_per_ip: u32,
    /// Rate limits, every one of which must be satisfied. Null means none.
    pub max_connection_rate: *const Rate,
    /// How many entries `max_connection_rate` holds.
    pub rate_count: usize,
    /// The number of addresses whose connection history is remembered.
    pub max_connection_history: usize,
    /// The stack size for a worker thread.
    pub worker_stack_size: usize,
    /// The number of pending handshakes one address may hold on one port;
    /// its connections past that wait. Zero is a quarter of
    /// `message.max_pending_handshakes` while `max_connections_per_ip` is
    /// set, and unbounded otherwise.
    pub max_pending_handshakes_per_ip: u32,
}

impl ServerLimits {
    /// The [`ServerLimits`] this stands for.
    ///
    /// [`ServerLimits`]: crate::api::server::ServerLimits
    ///
    /// # Safety
    ///
    /// `max_connection_rate` must either be null or point to `rate_count`
    /// readable [`Rate`] values.
    pub unsafe fn parse(&self) -> crate::api::server::ServerLimits {
        // SAFETY: `max_connection_rate` is null or points to `rate_count`
        // rates, as the caller promises.
        let rate = unsafe { Slice::array(self.max_connection_rate, self.rate_count) }.iter().map(|entry| (entry.period, entry.count)).collect();

        crate::api::server::ServerLimits {
            message: self.message.parse(),
            backlog: self.backlog,
            max_connections: self.max_connections,
            max_connections_per_ip: self.max_connections_per_ip,
            max_connection_rate: rate,
            max_connection_history: self.max_connection_history,
            worker_stack_size: self.worker_stack_size,
            max_pending_handshakes_per_ip: self.max_pending_handshakes_per_ip,
        }
    }

    /// The C half of `limits`, field for field.
    ///
    /// The rate list cannot cross without a caller-owned array to point into,
    /// so it comes back empty.
    pub fn build(limits: &crate::api::server::ServerLimits) -> Self {
        Self {
            message: Limits::build(&limits.message),
            backlog: limits.backlog,
            max_connections: limits.max_connections,
            max_connections_per_ip: limits.max_connections_per_ip,
            max_connection_rate: std::ptr::null(),
            rate_count: 0,
            max_connection_history: limits.max_connection_history,
            worker_stack_size: limits.worker_stack_size,
            max_pending_handshakes_per_ip: limits.max_pending_handshakes_per_ip,
        }
    }
}

/// The default [`ServerLimits`], to be adjusted and passed back.
///
/// [`ServerLimits`]: crate::api::server::ServerLimits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_limits_default() -> ServerLimits {
    crate::ffi::Guard::run(move || ServerLimits::build(&crate::api::server::ServerLimits::default()))
}

/// The server limits for small memory:
/// [`ServerLimits::compact`](crate::api::server::ServerLimits::compact).
///
/// A server configured for small memory
/// ([`ServerConfig::compact`](crate::api::server::ServerConfig::compact)) is
/// the default configuration with its `limits` pointing at these.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_limits_compact() -> ServerLimits {
    crate::ffi::Guard::run(move || ServerLimits::build(&crate::api::server::ServerLimits::compact()))
}

/// How a [`Server`] is configured.
///
/// Passing null wherever one of these is asked for takes every default: every
/// version on offer, the default connection ceilings, `SO_REUSEPORT` on, a Unix socket its owner
/// and group may connect to, the IPv4 loopback address bound, and no identity, which leaves a TCP port in plaintext and a
/// QUIC port unservable. A null pointer inside the struct takes that field's
/// default the same way.
///
/// The identity and ECH handles are borrowed: the server copies what it needs,
/// so they may be freed once the server is built.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerConfig {
    /// The versions to offer, as `soyokaze_version_t` numbers. Null offers
    /// every supported version; each port narrows this to what it can carry.
    pub versions: *const i32,
    /// How many entries `versions` holds.
    pub version_count: usize,

    /// The limits this server and every connection it accepts hold themselves
    /// to.
    pub limits: *const ServerLimits,

    /// The identity to serve, from `soyokaze_identity_new` or
    /// `soyokaze_identity_from_pkcs12`. Takes precedence over `certificate`
    /// and `key`.
    pub identity: *const Identity,
    /// The certificate chain to serve, as DER or PEM, when `identity` is null.
    pub certificate: Slice,
    /// The private key to serve, as DER or PEM, when `identity` is null.
    pub key: Slice,

    /// The TLS details every context is built with. Null takes every default,
    /// as `soyokaze_tls_config_default` hands them out.
    pub tls: *const TLSConfig,

    /// The keys to offer Encrypted Client Hello with, from
    /// `soyokaze_ech_keys_generate` or `soyokaze_ech_keys_new`.
    pub ech: *const ECHKeys,

    /// The HSTS policy to attach to every secure response.
    pub hsts: *const HSTSPolicy,

    /// Whether sockets are opened with `SO_REUSEPORT`.
    pub reuseport: bool,

    /// The filesystem mode a Unix socket is bound at. Zero leaves it the mode
    /// the process umask gave it.
    pub uds_mode: u32,

    /// The address TCP and QUIC ports bind to, as text: `::` for every
    /// interface, dual stack, `0.0.0.0` for every interface over IPv4, or one
    /// interface's address. Absent or empty takes the default, `127.0.0.1`,
    /// which only this machine reaches.
    pub address: Slice,
    /// How many leading bits of an IPv6 address name one peer for the
    /// per-address limits, 1 to 128. Zero takes the default, 64.
    pub ipv6_prefix: u8,
    /// In seconds, the first pause after an accept fails for want of a
    /// resource. Zero takes the default, 0.01; a negative value does not
    /// pause.
    pub accept_backoff_initial: f64,
    /// In seconds, the longest such pause. Zero takes the default, 1; a
    /// negative value does not pause.
    pub accept_backoff_maximum: f64,
    /// In seconds, how long a session ticket key seals new tickets before the
    /// next takes over. Zero takes the default, 48 hours, and so does a
    /// negative value: the crate reads its own zero as the default too.
    pub ticket_rotation: f64,
    /// Whether a QUIC port starts handshakes without first validating the
    /// client's address with a Retry. False, the default, validates; see
    /// [`ServerConfig::quic_retry`].
    ///
    /// Named for turning it off so that zero keeps the default, as every
    /// field added after the first release does.
    ///
    /// [`ServerConfig::quic_retry`]: crate::api::server::ServerConfig::quic_retry
    pub disable_quic_retry: bool,
    /// In seconds, how long [`soyokaze_server_handle_close`] given zero lets
    /// connections finish before aborting the rest:
    /// [`ServerConfig::shutdown_timeout`]. Zero takes the default, 30; a
    /// negative value waits as long as they take. Added after 0.8.1.
    ///
    /// [`ServerConfig::shutdown_timeout`]: crate::api::server::ServerConfig::shutdown_timeout
    pub shutdown_timeout: f64,
    /// The certificates a client certificate must chain to, each DER or
    /// PEM: non-null asks every TLS client for a certificate (mutual TLS,
    /// [`ClientAuth`](crate::tls::ClientAuth)), null asks none. Added after
    /// 0.8.1, as is `client_auth_required`.
    pub client_auth_roots: *const Slice,
    /// How many entries `client_auth_roots` holds; at least one is needed.
    pub client_auth_root_count: usize,
    /// Whether a client that presents no certificate is refused, rather
    /// than served with no peer certificate.
    pub client_auth_required: bool,
    /// Identities served for particular server names, chosen by the name
    /// a client asks for: [`ServerConfig::server_names`]. Null names none.
    /// Added after 0.8.1, as is every field below.
    ///
    /// [`ServerConfig::server_names`]: crate::api::server::ServerConfig::server_names
    pub server_names: *const NamedIdentity,
    /// How many entries `server_names` holds.
    pub server_name_count: usize,
    /// How a PROXY protocol header is read off every stream connection;
    /// null reads none.
    pub proxy_protocol: *const crate::ffi::proxyprotocol::ProxyProtocol,
    /// What is told of connections and exchanges; a null `on_event`
    /// observes nothing.
    pub observer: Observer,
    /// Whether a response the handler gave no `Server` field is sent without
    /// `Server: Soyokaze`: [`ServerConfig::server_header`] turned off.
    ///
    /// Named for turning it off so that zero keeps the default. Added after
    /// 0.8.1.
    ///
    /// [`ServerConfig::server_header`]: crate::api::server::ServerConfig::server_header
    pub omit_server_header: bool,
}

impl ServerConfig {
    /// The configuration a null pointer stands for.
    pub const DEFAULT: Self = Self {
        versions: std::ptr::null(),
        version_count: 0,
        limits: std::ptr::null(),
        identity: std::ptr::null(),
        certificate: Slice::ABSENT,
        key: Slice::ABSENT,
        tls: std::ptr::null(),
        ech: std::ptr::null(),
        hsts: std::ptr::null(),
        reuseport: true,
        uds_mode: crate::api::server::ServerConfig::UDS_MODE,
        address: Slice::ABSENT,
        ipv6_prefix: 0,
        accept_backoff_initial: 0.0,
        accept_backoff_maximum: 0.0,
        ticket_rotation: 0.0,
        disable_quic_retry: false,
        shutdown_timeout: 0.0,
        client_auth_roots: std::ptr::null(),
        client_auth_root_count: 0,
        client_auth_required: false,
        server_names: std::ptr::null(),
        server_name_count: 0,
        proxy_protocol: std::ptr::null(),
        observer: Observer { context: std::ptr::null_mut(), on_event: None },
        omit_server_header: false,
    };

    /// The [`Server`] this configures.
    ///
    /// `None` when a version number names no version, the address is not an
    /// IP address, the IPv6 prefix is past 128, a client-auth root is null,
    /// client certificates are required with no roots to verify them, or only
    /// one of `certificate` and `key` is there with no `identity` to take
    /// their place.
    ///
    /// # Safety
    ///
    /// Every pointer in the struct must either be null or point to its stated
    /// number of readable elements, themselves valid; `identity` and `ech`
    /// must be handles that have not been freed.
    pub unsafe fn build(&self) -> Option<Server> {
        let mut config = crate::api::server::ServerConfig {
            reuseport: self.reuseport,
            uds_mode: self.uds_mode,
            quic_retry: !self.disable_quic_retry,
            server_header: !self.omit_server_header,
            ..Default::default()
        };

        // SAFETY: the caller promises `self.versions` is null or points to
        // `self.version_count` readable `i32`s that outlive this call.
        let versions = unsafe { Version::read_all(self.versions, self.version_count) }?;
        if !versions.is_empty() {
            config.versions = versions;
        }

        // SAFETY: the caller of this method promises `self.limits` is null or
        // points to a readable `ServerLimits`.
        if let Some(limits) = unsafe { self.limits.as_ref() } {
            // SAFETY: the caller of this method promises the rates `limits`
            // points to are null or `rate_count` readable `Rate`s.
            config.limits = unsafe { limits.parse() };
        }

        // SAFETY: the caller of this method promises `self.identity` is null or
        // a live `Identity` handle.
        if let Some(identity) = unsafe { self.identity.as_ref() } {
            config.identity = Some(identity.clone());
        } else {
            match (
                // SAFETY: the caller of this method promises
                // `self.certificate.data` is null or points to
                // `self.certificate.len` readable octets, which outlive this call.
                unsafe { Slice::borrow(self.certificate.data, self.certificate.len) },
                // SAFETY: the caller of this method promises `self.key.data` is
                // null or points to `self.key.len` readable octets, which outlive
                // this call.
                unsafe { Slice::borrow(self.key.data, self.key.len) },
            ) {
                (Some(certificate), Some(key)) => config.identity = Some(Identity::new(vec![certificate.to_vec()], key.to_vec())),
                (None, None) => {}
                // One without the other was meant to serve TLS and cannot:
                // taken as neither, the server would answer in plaintext.
                _ => return None,
            }
        }

        // SAFETY: the caller of this method promises `self.tls` is null or
        // points to a readable `TLSConfig`.
        if let Some(tls) = unsafe { self.tls.as_ref() } {
            // SAFETY: the caller of this method promises the slices `tls` holds
            // are null or point to their stated number of readable octets.
            config.tls = unsafe { tls.parse() }?;
        }

        // SAFETY: the caller of this method promises `self.ech` is null or a
        // live `ECHKeys` handle.
        if let Some(ech) = unsafe { self.ech.as_ref() } {
            config.ech = Some(ech.clone());
        }

        // SAFETY: the caller of this method promises `self.hsts` is null or
        // points to a readable `HSTSPolicy`.
        if let Some(hsts) = unsafe { self.hsts.as_ref() } {
            config.hsts = Some(hsts.parse());
        }

        // SAFETY: the caller of this method promises `self.address.data` is
        // null or points to `self.address.len` readable octets, which outlive
        // this call.
        if let Some(address) = unsafe { Slice::borrow_text(self.address.data, self.address.len) }.filter(|address| !address.is_empty()) {
            config.address = address.parse().ok()?;
        } else if !self.address.data.is_null() && self.address.len != 0 {
            return None;
        }

        match self.ipv6_prefix {
            0 => {}
            prefix @ 1..=128 => config.ipv6_prefix = prefix,
            _ => return None,
        }

        config.accept_backoff.initial = Double::parse(self.accept_backoff_initial, config.accept_backoff.initial);
        config.accept_backoff.maximum = Double::parse(self.accept_backoff_maximum, config.accept_backoff.maximum);
        config.ticket_rotation = Double::parse(self.ticket_rotation, config.ticket_rotation);
        config.shutdown_timeout = Double::parse(self.shutdown_timeout, config.shutdown_timeout);

        if !self.client_auth_roots.is_null() {
            // SAFETY: the caller of this method promises `client_auth_roots`
            // points to `client_auth_root_count` slices, each pointing to its
            // stated number of readable octets.
            let roots = unsafe { Slice::array(self.client_auth_roots, self.client_auth_root_count) };
            // SAFETY: as above.
            let roots = roots.iter().map(|slice| unsafe { Slice::borrow(slice.data, slice.len) }.map(<[u8]>::to_vec)).collect::<Option<Vec<_>>>()?;
            config.client_auth = Some(crate::tls::ClientAuth { required: self.client_auth_required, roots });
        } else if self.client_auth_required {
            return None;
        }

        // SAFETY: the caller of this method promises `server_names` is null or
        // points to `server_name_count` valid entries.
        config.server_names = unsafe { NamedIdentity::read_all(self.server_names, self.server_name_count) }?;

        // SAFETY: the caller of this method promises `proxy_protocol` is null
        // or points to readable settings whose `sources` is null or live.
        config.proxy_protocol = unsafe { self.proxy_protocol.as_ref() }.map(|settings| unsafe { settings.parse() });

        if let Some(on_event) = self.observer.on_event {
            config.observer = Some(std::sync::Arc::new(CallbackObserver { context: self.observer.context, on_event }));
        }

        Some(Server::new(config))
    }
}

/// The configuration a null pointer stands for, to be adjusted and passed to
/// [`soyokaze_server_new`].
///
/// Starting from this rather than from a zeroed struct is what keeps a caller
/// working when fields are added.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_config_default() -> ServerConfig {
    crate::ffi::Guard::run(move || ServerConfig::DEFAULT)
}

/// Builds a [`Server`].
///
/// A null `config` takes [`ServerConfig::DEFAULT`]. Returns null when the
/// configuration holds an unusable entry.
///
/// # Safety
///
/// `config` must either be null or point to a readable [`ServerConfig`] whose
/// own pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_new(config: Option<&ServerConfig>) -> *mut Server {
    crate::ffi::Guard::run(move || {
        let config = config.copied().unwrap_or(ServerConfig::DEFAULT);

        // SAFETY: the caller promises every pointer `config` holds is null or valid
        // for what it is read as, which is what `ServerConfig::build` asks.
        match unsafe { config.build() } {
            Some(server) => Box::into_raw(Box::new(server)),
            None => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`Server`].
///
/// A server that is already serving may be released; the [`ServerHandle`] keeps
/// what it needs.
///
/// # Safety
///
/// `server` must come from [`soyokaze_server_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_free(server: *mut Server) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `server` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(server) }
    })
}

/// Binds every port and starts serving.
///
/// Returns as soon as the ports are bound; the accept loops keep running on
/// `runtime`, which must outlive the returned handle. Requests and WebSockets
/// are handed to the callbacks of `handler`, which is copied; see
/// [`HandlerCallbacks`]. A null `handler`, or one without `on_request`, is
/// refused with [`Status::Invalid`]: every request needs an answer.
///
/// # Safety
///
/// `runtime` and `server` must be handles that have not been freed,
/// `handler` must either be null or point to a readable [`HandlerCallbacks`],
/// `ports` must point to `port_count` readable [`Port`] values whose own
/// pointers are valid, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_serve(
    runtime: Option<&Runtime>,
    server: Option<&Server>,
    handler: *const HandlerCallbacks,
    ports: *const Port,
    port_count: usize,
    out: Option<&mut MaybeUninit<*mut CountedServerHandle>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(server)) = (runtime, server) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `ports` is null or points to `port_count`
        // readable ports whose paths are null or valid.
        let Some(bound) = (unsafe { Port::parse_all(ports, port_count) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let callbacks = CallbackCount::new();
        // SAFETY: the caller promises `handler` is null or points to a readable
        // `HandlerCallbacks`.
        let Some(handler) = (unsafe { CallbackHandler::of(handler, server.config.limits.message, &callbacks) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let handler = CallbackHandler { slots: std::sync::Arc::clone(&runtime.1), ..handler };

        let result = runtime.block_on(CountedObserver::over(server, &callbacks).serve(handler, &bound));
        ErrorHandle::complete(out, error, result.map(|handle| Box::into_raw(Box::new(CountedServerHandle { handle, callbacks }))))
    })
}

/// The port the first listener actually bound.
///
/// This is how to find a port the kernel chose, when zero was asked for.
/// Returns zero when nothing is bound, or when the first listener is a Unix
/// socket.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_port(handle: Option<&CountedServerHandle>) -> u16 {
    crate::ffi::Guard::run(move || handle.and_then(|handle| handle.handle.address()).map_or(0, |address| address.port()))
}

/// How many addresses the handle bound.
///
/// A Unix socket has no address, so this may be fewer than the ports served.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_address_count(handle: Option<&CountedServerHandle>) -> usize {
    crate::ffi::Guard::run(move || handle.map_or(0, |handle| handle.handle.addresses.len()))
}

/// The port of the address at `index`, or zero when there is no such address.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_port_at(handle: Option<&CountedServerHandle>, index: usize) -> u16 {
    crate::ffi::Guard::run(move || handle.and_then(|handle| handle.handle.addresses.get(index)).map_or(0, |address| address.port()))
}

/// Stops accepting, signals every connection to finish (the callback handler
/// answers the exchange in progress and closes), waits for connections to
/// finish, and releases the handle.
///
/// Callbacks may still be running when this returns under a timeout, but
/// none starts afterwards; take [`soyokaze_server_handle_callbacks`] first to
/// learn when they are done.
///
/// `timeout` bounds the wait in seconds; connections still running when it
/// passes are aborted. Zero takes the server's `shutdown_timeout` (30 s by
/// default), and a negative `timeout` waits as long as it takes: the Rust
/// `None` and `Some(0.0)`. Every WebSocket is closed with `1001 Going Away`.
/// On [`Status::Ok`] the handle is consumed — the caller must not free it.
///
/// A null `runtime` or `handle` is refused with [`Status::Invalid`] and
/// nothing is consumed. Without a runtime the server cannot be closed, and
/// freeing its handle anyway would leave it serving with nothing left to stop
/// it. A call made on a thread driving asynchronous work, where it cannot
/// wait, is refused with [`Status::Runtime`] and consumes nothing either.
///
/// # Safety
///
/// `runtime` must either be null or be a handle that has not been freed, and
/// `handle` must either be null or be one the caller owns and has not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_handle_close(runtime: Option<&Runtime>, handle: *mut CountedServerHandle, timeout: f64) -> Status {
    crate::ffi::Guard::run(move || {
        // Checked before the handle is taken: taking it is what frees it.
        let Some(runtime) = runtime else {
            return Status::Invalid;
        };

        if handle.is_null() {
            return Status::Invalid;
        }

        // The handle is taken inside the future, once it is being driven: a
        // call made where it cannot block is refused before the future is
        // ever polled, and leaves the handle the caller's, to close from
        // somewhere it can.
        let closing = async move {
            // SAFETY: the caller promises `handle` is a live handle from
            // `Box::into_raw`, which it hands over here; it is not null.
            let Some(handle) = unsafe { Owned::from_raw(handle) }.take() else {
                return Status::Invalid;
            };

            let CountedServerHandle { handle, callbacks } = handle;
            handle.close(Double::optional(timeout)).await;
            callbacks.seal();
            Status::Ok
        };

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(closing))) {
            Ok(status) => status,
            Err(payload) if payload.is::<crate::ffi::InsideRuntime>() => Status::Runtime,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    })
}

/// Runs the server across several threads, each with its own runtime.
///
/// The multi-worker counterpart of [`soyokaze_server_serve`]: no runtime is
/// passed in, because each worker brings its own, and the callbacks are the
/// same, and a handler without `on_request` is refused as it is there. A `workers` of
/// zero takes one per core. Returns once every worker is ready, so a bind
/// failure surfaces here.
///
/// # Safety
///
/// `server` must be a handle that has not been freed, `handler` must either
/// be null or point to a readable [`HandlerCallbacks`], `ports` must point to
/// `port_count` readable [`Port`] values whose own pointers are valid, and
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_run(
    server: Option<&Server>,
    handler: *const HandlerCallbacks,
    ports: *const Port,
    port_count: usize,
    workers: u32,
    out: Option<&mut MaybeUninit<*mut crate::ffi::api::cluster::CountedCluster>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller's promises are the ones
        // `soyokaze_server_run_with` asks for.
        unsafe { soyokaze_server_run_with(server, handler, ports, port_count, workers, 0, out, error) }
    })
}

/// [`soyokaze_server_run`] with at most `blocking_threads` threads on each
/// worker for callbacks, files and names, read as
/// `soyokaze_runtime_new_with` reads it: zero takes 512.
///
/// # Safety
///
/// As [`soyokaze_server_run`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_run_with(
    server: Option<&Server>,
    handler: *const HandlerCallbacks,
    ports: *const Port,
    port_count: usize,
    workers: u32,
    blocking_threads: u32,
    out: Option<&mut MaybeUninit<*mut crate::ffi::api::cluster::CountedCluster>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(server) = server else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `ports` is null or points to `port_count`
        // readable ports whose paths are null or valid.
        let Some(bound) = (unsafe { Port::parse_all(ports, port_count) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let workers = match workers {
            0 => Cluster::cores(),
            count => count as usize,
        };

        let callbacks = CallbackCount::new();
        // SAFETY: the caller promises `handler` is null or points to a readable
        // `HandlerCallbacks`.
        let Some(handler) = (unsafe { CallbackHandler::of(handler, server.config.limits.message, &callbacks) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let threads = CallbackSlots::threads(blocking_threads);
        let handler = CallbackHandler { slots: CallbackSlots::new(threads), ..handler };

        let result = CountedObserver::over(server, &callbacks).run_with(handler, &bound, workers, threads);
        if result.is_err() {
            // A worker that did start may have answered requests before
            // another failed to.
            callbacks.drain();
        }
        ErrorHandle::complete(out, error, result.map(|cluster| Box::into_raw(Box::new(crate::ffi::api::cluster::CountedCluster { cluster, callbacks }))))
    })
}

/// A bound socket that no runtime has adopted yet.
///
/// Sockets are opened before worker threads start, so this is deliberately
/// runtime-free. A caller that wants to bind its ports itself — to drop
/// privileges after binding, or to hand a socket to another process — opens
/// one with [`soyokaze_server_open`] and reads the descriptor off it.
pub use crate::api::server::RawSocket;

/// Binds one port without starting anything on it.
///
/// The socket is bound and, for a stream port, listening, but nothing accepts
/// from it until a server adopts it. Freed with
/// [`soyokaze_raw_socket_free`]. A null `out` is refused with
/// [`Status::Invalid`] before anything is bound, as every call that hands a
/// handle back refuses one.
///
/// # Safety
///
/// `server` must either be null or be a handle that has not been freed,
/// `target` must point to a readable [`Port`], and `out` must either be null
/// or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_open(
    server: Option<&Server>,
    target: Option<&Port>,
    out: Option<&mut MaybeUninit<*mut RawSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises the path `target` holds is null or points to
        // `path_len` readable octets.
        let (Some(server), Some(target)) = (server, target.and_then(|target| unsafe { target.parse() })) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = server.open(&target);
        ErrorHandle::complete(out, error, result.map(|socket| Box::into_raw(Box::new(socket))))
    })
}

/// Releases a [`RawSocket`], closing it.
///
/// # Safety
///
/// `socket` must come from [`soyokaze_server_open`] or
/// [`soyokaze_raw_socket_share`], and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_raw_socket_free(socket: *mut RawSocket) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `socket` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(socket) }
    })
}

/// The address the socket is bound to, as text, owned by the caller.
///
/// An empty buffer with a null pointer means the address cannot be read, which
/// is what a Unix socket always reports.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_address(socket: Option<&RawSocket>) -> crate::ffi::Buffer {
    crate::ffi::Guard::run(move || match socket.and_then(|socket| socket.address().ok()) {
        Some(address) => crate::ffi::Buffer::new(address.to_string().into_bytes()),
        None => crate::ffi::Buffer::EMPTY,
    })
}

/// The port the socket is bound to, or zero when it has none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_port(socket: Option<&RawSocket>) -> u16 {
    crate::ffi::Guard::run(move || socket.and_then(|socket| socket.address().ok()).map_or(0, |address| address.port()))
}

/// Duplicates the descriptor, so several workers may accept from one socket.
///
/// This is the fallback when `SO_REUSEPORT` is off, and the only way for a
/// Unix socket, which cannot be bound twice. A null `out` is refused with
/// [`Status::Invalid`] before anything is duplicated.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_share(
    socket: Option<&RawSocket>,
    out: Option<&mut MaybeUninit<*mut RawSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(socket) = socket else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = socket.share();
        ErrorHandle::complete(out, error, result.map(|shared| Box::into_raw(Box::new(shared))))
    })
}

/// The descriptor underneath, for a caller handing the socket elsewhere.
///
/// The socket still owns the descriptor: freeing the handle closes it, so a
/// caller that passes this on must keep the handle alive for as long as the
/// descriptor is in use.
///
/// `-1` for a null handle.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_descriptor(socket: Option<&RawSocket>) -> i32 {
    crate::ffi::Guard::run(move || {
        use std::os::fd::AsRawFd;

        match socket {
            Some(RawSocket::UDS(listener)) => listener.as_raw_fd(),
            Some(RawSocket::TCP(listener)) => listener.as_raw_fd(),
            Some(RawSocket::QUIC(socket)) => socket.as_raw_fd(),
            None => -1,
        }
    })
}

/// Takes up a socket opened elsewhere and handed over by its descriptor, as
/// [`RawSocket::from_descriptor`] does.
///
/// `transport` is a `soyokaze_transport_kind_t`: what the socket is to carry,
/// which it is checked against. The descriptor is duplicated, so it stays the
/// caller's whatever the result; freeing the handle closes the duplicate only.
/// An unknown `transport`, a negative `descriptor` and a null `out` are refused
/// with [`Status::Invalid`] before anything is duplicated.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_from_descriptor(
    transport: i32,
    descriptor: i32,
    out: Option<&mut MaybeUninit<*mut RawSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(transport) = crate::ffi::types::TransportKind::from_code(transport) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        if descriptor < 0 {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        // SAFETY: the caller hands over an open descriptor, borrowed for
        // this call only; it is duplicated before anything keeps it.
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(descriptor) };
        let result = RawSocket::from_descriptor(transport.parse(), borrowed);
        ErrorHandle::complete(out, error, result.map(|socket| Box::into_raw(Box::new(socket))))
    })
}

/// Starts serving on sockets already open, as [`Server::adopt`] does.
///
/// The counterpart of [`soyokaze_server_serve`] for sockets from
/// [`soyokaze_server_open`] or [`soyokaze_raw_socket_from_descriptor`]. The
/// sockets are borrowed: each is duplicated, so the caller frees its own
/// handles whenever it likes. An empty `sockets`, a null entry, and a null
/// `runtime`, `server`, `handler` or `out` are refused with
/// [`Status::Invalid`], as `soyokaze_server_serve` refuses its own.
///
/// # Safety
///
/// `runtime` and `server` must be handles that have not been freed,
/// `handler` must either be null or point to a readable [`HandlerCallbacks`],
/// `sockets` must point to `socket_count` readable pointers, each null or a
/// [`RawSocket`] that has not been freed, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_adopt(
    runtime: Option<&Runtime>,
    server: Option<&Server>,
    handler: *const HandlerCallbacks,
    sockets: *const *const RawSocket,
    socket_count: usize,
    out: Option<&mut MaybeUninit<*mut CountedServerHandle>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(server)) = (runtime, server) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `sockets` is null or points to
        // `socket_count` readable pointers.
        let pointers = unsafe { Slice::array(sockets, socket_count) };

        let mut borrowed = Vec::with_capacity(pointers.len());
        for &pointer in pointers {
            // SAFETY: the caller promises each entry is null or a live
            // `RawSocket`, borrowed for this call.
            let Some(socket) = (unsafe { pointer.as_ref() }) else {
                return ErrorHandle::refuse(error, Status::Invalid);
            };
            borrowed.push(socket);
        }

        let callbacks = CallbackCount::new();
        // SAFETY: the caller promises `handler` is null or points to a readable
        // `HandlerCallbacks`.
        let Some(handler) = (unsafe { CallbackHandler::of(handler, server.config.limits.message, &callbacks) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let handler = CallbackHandler { slots: std::sync::Arc::clone(&runtime.1), ..handler };

        let shared: Result<Vec<RawSocket>, _> = borrowed.iter().map(|socket| socket.share()).collect();
        let result = match shared {
            Ok(shared) => runtime.block_on(CountedObserver::over(server, &callbacks).adopt(handler, shared)),
            Err(failure) => Err(failure),
        };
        ErrorHandle::complete(out, error, result.map(|handle| Box::into_raw(Box::new(CountedServerHandle { handle, callbacks }))))
    })
}

/// How many versions the server accepts.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_version_count(server: Option<&Server>) -> usize {
    crate::ffi::Guard::run(move || server.map_or(0, |server| server.config.versions.len()))
}

/// The version at `index` among those the server accepts, or `-1` past the
/// end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_version_at(server: Option<&Server>, index: usize) -> i32 {
    crate::ffi::Guard::run(move || match server.and_then(|server| server.config.versions.get(index)) {
        Some(&version) => version as i32,
        None => -1,
    })
}

/// Whether the server binds each worker's socket with `SO_REUSEPORT`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_reuseport(server: Option<&Server>) -> bool {
    crate::ffi::Guard::run(move || server.is_some_and(|server| server.config.reuseport))
}

/// The filesystem mode the server binds a Unix socket at, or zero for the one
/// the process umask gives it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_uds_mode(server: Option<&Server>) -> u32 {
    crate::ffi::Guard::run(move || server.map_or(0, |server| server.config.uds_mode))
}

/// Builds the admission gate a [`ServerLimits`] describes.
///
/// The same gate a server built from those limits would admit connections
/// through. Freed with `soyokaze_gate_free`.
///
/// # Safety
///
/// `limits` must either be null or point to a readable [`ServerLimits`] whose
/// own pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_limits_gate(limits: Option<&ServerLimits>) -> *mut crate::ffi::api::gate::GateHandle {
    crate::ffi::Guard::run(move || {
        let limits = match limits {
            // SAFETY: the caller promises the rates `limits` points to are null or
            // `rate_count` readable `Rate`s.
            Some(limits) => unsafe { limits.parse() },
            None => crate::api::server::ServerLimits::default(),
        };

        Box::into_raw(Box::new(crate::ffi::api::gate::GateHandle(limits.gate())))
    })
}

/// The address at `index` a running server bound, as text, owned by the
/// caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_address_at(handle: Option<&CountedServerHandle>, index: usize) -> crate::ffi::Buffer {
    crate::ffi::Guard::run(move || match handle.and_then(|handle| handle.handle.addresses().get(index)) {
        Some(address) => crate::ffi::Buffer::new(address.to_string().into_bytes()),
        None => crate::ffi::Buffer::EMPTY,
    })
}
