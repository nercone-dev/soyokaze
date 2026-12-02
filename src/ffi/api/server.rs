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
use crate::api::server::{Handler, Server, ServerHandle};
use crate::ffi::{Owned, SendPtr};
use crate::ffi::types::Limits;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::hsts::HSTSPolicy;
use crate::ffi::types::Port;
use crate::ffi::tls::TLSConfig;
use crate::ffi::websocket::WebSocket;
use crate::ffi::{Runtime, Slice};
use crate::types::{Message, Request, Response, Version};
use crate::tls::{ECHKeys, Identity};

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
}

impl CallbackHandler {
    /// The handler a C caller's callbacks describe, or `None` when
    /// `callbacks` is null or names no `on_request`.
    ///
    /// # Safety
    ///
    /// `callbacks` must either be null or point to a readable
    /// [`HandlerCallbacks`].
    pub unsafe fn of(callbacks: *const HandlerCallbacks, limits: crate::websocket::WebSocketLimits, count: &std::sync::Arc<CallbackCount>) -> Option<Self> {
        // SAFETY: the caller promises `callbacks` is null or points to a
        // readable `HandlerCallbacks`.
        let callbacks = unsafe { callbacks.as_ref() }?;
        let mut limits = limits;

        if callbacks.websocket_any_origin {
            limits.origins = None;
        }

        Some(Self {
            on_request: callbacks.on_request?,
            websocket: callbacks.accept_websocket.zip(callbacks.on_websocket),
            context: callbacks.context,
            limits,
            callbacks: std::sync::Arc::clone(count),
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

/// How many callbacks of one server are queued or running.
///
/// Every [`CallbackHandler`] counts into one, which the handle a server is
/// served or run under shares, and which a caller can take a reference to
/// that outlives the handle ([`soyokaze_server_handle_callbacks`],
/// [`soyokaze_cluster_callbacks`]): a close under a deadline returns while
/// callbacks may still run, and only once this server's count is zero can the
/// caller free what they call into — without waiting for every other server
/// in the process to go quiet too.
///
/// [`soyokaze_cluster_callbacks`]: crate::ffi::api::cluster::soyokaze_cluster_callbacks
#[derive(Default)]
pub struct CallbackCount(std::sync::atomic::AtomicUsize);

impl CallbackCount {
    /// A count of zero.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// How many callbacks are counted now.
    pub fn get(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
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
    /// result is dropped.
    pub fn enter(server: &std::sync::Arc<CallbackCount>) -> Self {
        Self::count().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        server.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(std::sync::Arc::clone(server))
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
    InFlight::count().load(std::sync::atomic::Ordering::SeqCst)
}

/// How many callbacks the server `count` belongs to has queued or running.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_callback_count_in_flight(count: Option<&CallbackCount>) -> usize {
    count.map_or(0, CallbackCount::get)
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
    if !count.is_null() {
        // SAFETY: `count` is not null, and the caller promises it came from
        // `Arc::into_raw` in `soyokaze_server_handle_callbacks` or
        // `soyokaze_cluster_callbacks` and is released once, here.
        drop(unsafe { std::sync::Arc::from_raw(count.cast_const()) });
    }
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
    handle.map_or(std::ptr::null_mut(), |handle| CallbackCount::into_raw(&handle.callbacks))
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
        let counted = InFlight::enter(&self.callbacks);

        let answered = tokio::task::spawn_blocking(move || {
            let (context, request, _counted) = (context, request, counted);
            // SAFETY: `OnRequest` returns null or a message handle the library
            // made, which the callback hands over, so it is owned by no one
            // else.
            unsafe { Owned::from_raw(callback(context.0, request.into_raw())) }
        })
        .await;

        answered.ok().and_then(Owned::take).and_then(|message| Response::try_from(message).ok()).unwrap_or_else(|| Response::new(500))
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
        copy.security = request.security;

        let context = SendPtr(self.context);
        let counted = InFlight::enter(&self.callbacks);

        tokio::task::spawn_blocking(move || {
            let (context, _counted) = (context, counted);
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
        let counted = InFlight::enter(&self.callbacks);

        let _ = tokio::task::spawn_blocking(move || {
            let (context, socket, request, _counted) = (context, socket, request, counted);
            callback(context.0, socket.into_raw(), request.into_raw())
        })
        .await;
    }

    fn websocket_limits(&self) -> crate::websocket::WebSocketLimits {
        self.limits
    }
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
        }
    }
}

/// The default [`ServerLimits`], to be adjusted and passed back.
///
/// [`ServerLimits`]: crate::api::server::ServerLimits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_limits_default() -> ServerLimits {
    ServerLimits::build(&crate::api::server::ServerLimits::default())
}

/// How a [`Server`] is configured.
///
/// Passing null wherever one of these is asked for takes every default: every
/// version on offer, the default connection ceilings, `SO_REUSEPORT` on, a Unix socket its owner
/// and group may connect to, every interface bound, and no identity, which leaves a TCP port in plaintext and a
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

    /// The address TCP and QUIC ports bind to, as text (`127.0.0.1`, `::1`).
    /// Absent or empty binds every interface, dual stack.
    pub address: Slice,
    /// How many leading bits of an IPv6 address name one peer for the
    /// per-address limits, 1 to 128. Zero takes the default, 64.
    pub ipv6_prefix: u8,
    /// In seconds, the first pause after an accept fails for want of a
    /// resource. Zero or below takes the default, 0.01.
    pub accept_backoff_initial: f64,
    /// In seconds, the longest such pause. Zero or below takes the default, 1.
    pub accept_backoff_maximum: f64,
    /// In seconds, how long a session ticket key seals new tickets before the
    /// next takes over. Zero or below takes the default, 48 hours.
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
    };

    /// The [`Server`] this configures.
    ///
    /// `None` when a version number names no version, the address is not an
    /// IP address, or the IPv6 prefix is past 128.
    ///
    /// # Safety
    ///
    /// Every pointer in the struct must either be null or point to its stated
    /// number of readable elements, themselves valid; `identity` and `ech`
    /// must be handles that have not been freed.
    pub unsafe fn build(&self) -> Option<Server> {
        let mut config = crate::api::server::ServerConfig { reuseport: self.reuseport, uds_mode: self.uds_mode, quic_retry: !self.disable_quic_retry, ..Default::default() };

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
        } else if let (Some(certificate), Some(key)) = (
            // SAFETY: the caller of this method promises
            // `self.certificate.data` is null or points to
            // `self.certificate.len` readable octets, which outlive this call.
            unsafe { Slice::borrow(self.certificate.data, self.certificate.len) },
            // SAFETY: the caller of this method promises `self.key.data` is
            // null or points to `self.key.len` readable octets, which outlive
            // this call.
            unsafe { Slice::borrow(self.key.data, self.key.len) },
        ) {
            config.identity = Some(Identity::new(vec![certificate.to_vec()], key.to_vec()));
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

        let armed = crate::helpers::sync::Timeout::armed;
        if armed(self.accept_backoff_initial) {
            config.accept_backoff.initial = self.accept_backoff_initial;
        }
        if armed(self.accept_backoff_maximum) {
            config.accept_backoff.maximum = self.accept_backoff_maximum;
        }
        if armed(self.ticket_rotation) {
            config.ticket_rotation = self.ticket_rotation;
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
    ServerConfig::DEFAULT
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
    let config = config.copied().unwrap_or(ServerConfig::DEFAULT);

    // SAFETY: the caller promises every pointer `config` holds is null or valid
    // for what it is read as, which is what `ServerConfig::build` asks.
    match unsafe { config.build() } {
        Some(server) => Box::into_raw(Box::new(server)),
        None => std::ptr::null_mut(),
    }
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
    // SAFETY: the caller promises `server` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { Owned::free(server) }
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
pub unsafe extern "C" fn soyokaze_server_serve(runtime: Option<&Runtime>, server: Option<&Server>, handler: *const HandlerCallbacks, ports: *const Port, port_count: usize, out: Option<&mut MaybeUninit<*mut CountedServerHandle>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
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
    let Some(handler) = (unsafe { CallbackHandler::of(handler, server.config.limits.message.into(), &callbacks) }) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = runtime.0.block_on(server.serve(handler, &bound));
    ErrorHandle::complete(out, error, result.map(|handle| Box::into_raw(Box::new(CountedServerHandle { handle, callbacks }))))
}

/// The port the first listener actually bound.
///
/// This is how to find a port the kernel chose, when zero was asked for.
/// Returns zero when nothing is bound, or when the first listener is a Unix
/// socket.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_port(handle: Option<&CountedServerHandle>) -> u16 {
    handle.and_then(|handle| handle.handle.address()).map_or(0, |address| address.port())
}

/// How many addresses the handle bound.
///
/// A Unix socket has no address, so this may be fewer than the ports served.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_address_count(handle: Option<&CountedServerHandle>) -> usize {
    handle.map_or(0, |handle| handle.handle.addresses.len())
}

/// The port of the address at `index`, or zero when there is no such address.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_port_at(handle: Option<&CountedServerHandle>, index: usize) -> u16 {
    handle
        .and_then(|handle| handle.handle.addresses.get(index))
        .map_or(0, |address| address.port())
}

/// Stops accepting, signals every connection to finish (the callback handler
/// answers the exchange in progress and closes), waits for connections to
/// finish, and releases the handle.
///
/// Callbacks may still be running when this returns under a timeout; take
/// [`soyokaze_server_handle_callbacks`] first to learn when they are done.
///
/// `timeout` bounds the wait in seconds; connections still running when it
/// passes are aborted. A negative `timeout` waits as long as it takes. On
/// [`Status::Ok`] the handle is consumed — the caller must not free it.
///
/// A null `runtime` or `handle` is refused with [`Status::Invalid`] and
/// nothing is consumed. Without a runtime the server cannot be closed, and
/// freeing its handle anyway would leave it serving with nothing left to stop
/// it.
///
/// # Safety
///
/// `runtime` must either be null or be a handle that has not been freed, and
/// `handle` must either be null or be one the caller owns and has not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_server_handle_close(runtime: Option<&Runtime>, handle: *mut CountedServerHandle, timeout: f64) -> Status {
    // Checked before the handle is taken: taking it is what frees it.
    let Some(runtime) = runtime else {
        return Status::Invalid;
    };

    // SAFETY: the caller promises `handle` is null or a live handle from
    // `Box::into_raw`, which it hands over here.
    let Some(handle) = unsafe { Owned::from_raw(handle) }.take() else {
        return Status::Invalid;
    };

    runtime.0.block_on(handle.handle.close((timeout >= 0.0).then_some(timeout)));
    Status::Ok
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
pub unsafe extern "C" fn soyokaze_server_run(server: Option<&Server>, handler: *const HandlerCallbacks, ports: *const Port, port_count: usize, workers: u32, out: Option<&mut MaybeUninit<*mut crate::ffi::api::cluster::CountedCluster>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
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
    let Some(handler) = (unsafe { CallbackHandler::of(handler, server.config.limits.message.into(), &callbacks) }) else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = server.run(handler, &bound, workers);
    ErrorHandle::complete(out, error, result.map(|cluster| Box::into_raw(Box::new(crate::ffi::api::cluster::CountedCluster { cluster, callbacks }))))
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
pub unsafe extern "C" fn soyokaze_server_open(server: Option<&Server>, target: Option<&Port>, out: Option<&mut MaybeUninit<*mut RawSocket>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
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
}

/// Releases a [`RawSocket`], closing it.
///
/// # Safety
///
/// `socket` must come from [`soyokaze_server_open`] or
/// [`soyokaze_raw_socket_share`], and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_raw_socket_free(socket: *mut RawSocket) {
    // SAFETY: the caller promises `socket` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { Owned::free(socket) }
}

/// The address the socket is bound to, as text, owned by the caller.
///
/// An empty buffer with a null pointer means the address cannot be read, which
/// is what a Unix socket always reports.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_address(socket: Option<&RawSocket>) -> crate::ffi::Buffer {
    match socket.and_then(|socket| socket.address().ok()) {
        Some(address) => crate::ffi::Buffer::new(address.to_string().into_bytes()),
        None => crate::ffi::Buffer::EMPTY,
    }
}

/// The port the socket is bound to, or zero when it has none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_port(socket: Option<&RawSocket>) -> u16 {
    socket.and_then(|socket| socket.address().ok()).map_or(0, |address| address.port())
}

/// Duplicates the descriptor, so several workers may accept from one socket.
///
/// This is the fallback when `SO_REUSEPORT` is off, and the only way for a
/// Unix socket, which cannot be bound twice. A null `out` is refused with
/// [`Status::Invalid`] before anything is duplicated.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_share(socket: Option<&RawSocket>, out: Option<&mut MaybeUninit<*mut RawSocket>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    let Some(socket) = socket else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let Some(out) = out else {
        return ErrorHandle::refuse(error, Status::Invalid);
    };

    let result = socket.share();
    ErrorHandle::complete(out, error, result.map(|shared| Box::into_raw(Box::new(shared))))
}

/// The descriptor underneath, for a caller handing the socket elsewhere.
///
/// The socket still owns the descriptor: freeing the handle closes it, so a
/// caller that passes this on must keep the handle alive for as long as the
/// descriptor is in use.
///
/// `-1` for a null handle, and on a platform whose sockets are not file
/// descriptors (Windows, where a socket is a 64-bit handle an `int` cannot
/// carry).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_raw_socket_descriptor(socket: Option<&RawSocket>) -> i32 {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;

        match socket {
            Some(RawSocket::UDS(listener)) => listener.as_raw_fd(),
            Some(RawSocket::TCP(listener)) => listener.as_raw_fd(),
            Some(RawSocket::QUIC(socket)) => socket.as_raw_fd(),
            None => -1,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = socket;
        -1
    }
}

/// How many versions the server accepts.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_version_count(server: Option<&Server>) -> usize {
    server.map_or(0, |server| server.config.versions.len())
}

/// The version at `index` among those the server accepts, or `-1` past the
/// end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_version_at(server: Option<&Server>, index: usize) -> i32 {
    match server.and_then(|server| server.config.versions.get(index)) {
        Some(&version) => version as i32,
        None => -1,
    }
}

/// Whether the server binds each worker's socket with `SO_REUSEPORT`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_reuseport(server: Option<&Server>) -> bool {
    server.is_some_and(|server| server.config.reuseport)
}

/// The filesystem mode the server binds a Unix socket at, or zero for the one
/// the process umask gives it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_uds_mode(server: Option<&Server>) -> u32 {
    server.map_or(0, |server| server.config.uds_mode)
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
    let limits = match limits {
        // SAFETY: the caller promises the rates `limits` points to are null or
        // `rate_count` readable `Rate`s.
        Some(limits) => unsafe { limits.parse() },
        None => crate::api::server::ServerLimits::default(),
    };

    Box::into_raw(Box::new(crate::ffi::api::gate::GateHandle(limits.gate())))
}

/// The address at `index` a running server bound, as text, owned by the
/// caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_server_handle_address_at(handle: Option<&CountedServerHandle>, index: usize) -> crate::ffi::Buffer {
    match handle.and_then(|handle| handle.handle.addresses().get(index)) {
        Some(address) => crate::ffi::Buffer::new(address.to_string().into_bytes()),
        None => crate::ffi::Buffer::EMPTY,
    }
}
