//! Dialling an origin and issuing requests, from C.
//!
//! [`soyokaze_client_send`] and [`soyokaze_client_get`] each dial, exchange one
//! message, and close. [`soyokaze_client_open`] hands back the connection
//! instead, so several messages may go over one.

use std::mem::MaybeUninit;
use std::sync::Arc;

use crate::api::client::Client;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::tls::{ECHEntry, TLSConfig};
use crate::ffi::types::Limits;
use crate::ffi::types::Port;
use crate::ffi::websocket::WebSocket;
use crate::ffi::{Buffer, Double, Interrupt, Owned, Runtime, Slice};
use crate::types::{Message, Method, Request, Role, URL, Version};
use crate::versions::connection::{AnyConnection, Connection};

/// An open connection, as a C caller holds it.
///
/// The connection sits beside the [`Interrupt`] that can make a call waiting
/// on it give up. The two are only ever reached apart, through
/// [`ConnectionHandle::parts`] and [`ConnectionHandle::interrupt`], never as
/// one reference to the whole: a call that is waiting holds the connection
/// mutably, and [`soyokaze_connection_interrupt`] reaches the flag from
/// another thread at the same time, which is sound only because the two never
/// overlap.
pub struct ConnectionHandle {
    /// The connection itself; `None` only while a call that consumes the
    /// handle is working on it.
    pub connection: Option<AnyConnection>,
    /// What makes a call waiting on it give up. Shared with every
    /// [`Interrupter`] made from the handle.
    pub interrupt: Arc<Interrupt>,
}

impl ConnectionHandle {
    /// A handle for `connection`, owned by the caller.
    pub fn into_raw(connection: AnyConnection) -> *mut ConnectionHandle {
        Box::into_raw(Box::new(ConnectionHandle { connection: Some(connection), interrupt: Arc::new(Interrupt::new()) }))
    }

    /// The connection, to read, or `None` for a null handle.
    ///
    /// # Safety
    ///
    /// `handle` must either be null or be a handle that has not been freed,
    /// with no call that changes it running.
    pub unsafe fn connection<'a>(handle: *const ConnectionHandle) -> Option<&'a AnyConnection> {
        if handle.is_null() {
            return None;
        }

        // SAFETY: `handle` is not null, and the caller promises it is a live
        // handle no call is changing, so the field may be read through it for
        // as long as the borrow lasts.
        unsafe { &(*handle).connection }.as_ref()
    }

    /// The connection, to change, and the flag beside it, or `None` for a
    /// null handle.
    ///
    /// # Safety
    ///
    /// `handle` must either be null or be a handle that has not been freed,
    /// with no other call but [`soyokaze_connection_interrupt`] running on it.
    pub unsafe fn parts<'a>(handle: *mut ConnectionHandle) -> Option<(&'a mut AnyConnection, &'a Interrupt)> {
        if handle.is_null() {
            return None;
        }

        // SAFETY: `handle` is not null, and the caller promises it is a live
        // handle nothing else but an interrupt is using. The two references are
        // to different fields, so the `&mut` to the connection never overlaps
        // the `&` to the flag another thread may hold.
        let (connection, interrupt) = unsafe { (&mut (*handle).connection, &(*handle).interrupt) };
        Some((connection.as_mut()?, interrupt))
    }

    /// The connection, taken out of its handle, and the flag, which stays in
    /// it; `None` for a null handle.
    ///
    /// # Safety
    ///
    /// As [`ConnectionHandle::parts`].
    pub unsafe fn take<'a>(handle: *mut ConnectionHandle) -> Option<(AnyConnection, &'a Interrupt)> {
        if handle.is_null() {
            return None;
        }

        // SAFETY: as in `parts`: the two references are to different fields.
        let (connection, interrupt) = unsafe { (&mut (*handle).connection, &(*handle).interrupt) };
        Some((connection.take()?, interrupt))
    }

    /// The flag alone, or `None` for a null handle.
    ///
    /// # Safety
    ///
    /// `handle` must either be null or be a handle that has not been freed.
    pub unsafe fn interrupt<'a>(handle: *const ConnectionHandle) -> Option<&'a Interrupt> {
        if handle.is_null() {
            return None;
        }

        // SAFETY: `handle` is not null, and the caller promises it is a live
        // handle. Only the flag is borrowed, never the whole struct, so this
        // does not overlap the `&mut` a waiting call holds on the connection.
        Some(unsafe { &(*handle).interrupt })
    }
}

/// What makes the calls waiting on one connection give up, apart from the
/// connection's own handle.
///
/// A call that consumes the handle frees it as it returns, and a thread that
/// means to interrupt the call cannot know that it has not. This stays valid
/// whatever became of the handle.
pub struct Interrupter(pub Arc<Interrupt>);

/// The limits a client applies on top of the per-message [`Limits`].
///
/// The C half of [`ClientLimits`], field for field.
///
/// [`ClientLimits`]: crate::api::client::ClientLimits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientLimits {
    /// The limits each connection holds itself to.
    pub message: Limits,
    /// In seconds, how long establishing one connection may take, TLS
    /// handshake included. Zero takes the default (10); a negative value
    /// waits forever.
    pub connection_timeout: f64,
}

impl ClientLimits {
    /// The [`ClientLimits`] this stands for.
    ///
    /// [`ClientLimits`]: crate::api::client::ClientLimits
    pub fn parse(&self) -> crate::api::client::ClientLimits {
        let defaults = crate::api::client::ClientLimits::default();
        crate::api::client::ClientLimits {
            message: self.message.parse_with(&defaults.message),
            connection_timeout: Double::parse(self.connection_timeout, defaults.connection_timeout),
        }
    }

    /// The C half of `limits`, field for field.
    pub fn build(limits: &crate::api::client::ClientLimits) -> Self {
        Self { message: Limits::build(&limits.message), connection_timeout: Double::build(limits.connection_timeout) }
    }
}

/// The default [`ClientLimits`], to be adjusted and passed back.
///
/// [`ClientLimits`]: crate::api::client::ClientLimits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_limits_default() -> ClientLimits {
    crate::ffi::Guard::run(move || ClientLimits::build(&crate::api::client::ClientLimits::default()))
}

/// The client limits for small memory:
/// [`ClientLimits::compact`](crate::api::client::ClientLimits::compact).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_limits_compact() -> ClientLimits {
    crate::ffi::Guard::run(move || ClientLimits::build(&crate::api::client::ClientLimits::compact()))
}

/// How a [`Client`] is configured.
///
/// Passing null wherever one of these is asked for takes every default:
/// negotiate the version, default limits, TLS on, the platform trust store,
/// no ECH, cookies kept, HSTS remembered. A null pointer inside the struct
/// takes that field's default the same way.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientConfig {
    /// The versions to offer, most preferred first, as `soyokaze_version_t`
    /// numbers. Null offers every supported version; exactly one entry pins
    /// the version instead of negotiating one.
    pub versions: *const i32,
    /// How many entries `versions` holds.
    pub version_count: usize,

    /// The limits every connection this client makes will hold itself to.
    pub limits: *const ClientLimits,

    /// Whether a stream transport is wrapped in TLS.
    pub secure: bool,
    /// Whether a cookie jar is kept across requests.
    pub cookies: bool,
    /// Whether an HSTS store is kept across requests.
    pub hsts: bool,

    /// The certificates to trust instead of the platform store, each DER or
    /// PEM. Null keeps the platform store.
    pub roots: *const Slice,
    /// How many entries `roots` holds.
    pub root_count: usize,

    /// The TLS details every context is built with. Null takes every default,
    /// as `soyokaze_tls_config_default` hands them out.
    pub tls: *const TLSConfig,

    /// The ECH configuration lists to use when dialling each host.
    pub ech: *const ECHEntry,
    /// How many entries `ech` holds.
    pub ech_count: usize,

    /// How many interim (1xx) responses a request reads past before giving
    /// up. Zero takes the default, 8.
    pub max_informational_responses: u32,
    /// In seconds, how long one exchange may take up to its response's head.
    /// Zero takes the default, 300; a negative value waits forever.
    pub request_timeout: f64,
    /// In seconds, how long a dial waits on one address before also trying
    /// the next (RFC 8305). Zero takes the default, 0.25; a negative value
    /// starts every attempt at once.
    pub connection_attempt_delay: f64,
    /// How many redirects `soyokaze_client_send` follows. Zero, the default,
    /// follows none.
    pub max_redirects: u32,
    /// Whether every request dials a connection of its own instead of reusing
    /// an idle one. False, the default, keeps idle connections.
    pub disable_pool: bool,
    /// The most idle connections kept for one origin. Zero takes the default, 8.
    pub pool_idle_per_origin: u32,
    /// The most idle connections kept in all. Zero takes the default, 64.
    pub pool_idle_total: u32,
    /// In seconds, how long a connection may sit idle. Zero takes the
    /// default, 30; a negative value (or infinity) keeps it until the caps or
    /// the peer close it.
    pub pool_idle_timeout: f64,
    /// In seconds, how long a whole request may take up to the last octet of
    /// the response body. Zero takes the default, which sets no bound; so
    /// does a negative value. Added after 0.8.1.
    pub total_timeout: f64,

    /// The identity to present when a server asks for a certificate (mutual
    /// TLS), from `soyokaze_identity_new` or `soyokaze_identity_from_pkcs12`;
    /// borrowed and copied. Null presents none. Added after 0.8.1, as is
    /// every field below.
    pub identity: *const crate::tls::Identity,
    /// Unix sockets to reach origins through:
    /// [`ClientConfig::unix_sockets`](crate::api::client::ClientConfig::unix_sockets).
    pub unix_sockets: *const OriginPath,
    /// How many entries `unix_sockets` holds.
    pub unix_socket_count: usize,
    /// The proxy every request goes through, as a proxy URL
    /// (`http://`, `https://`, `socks5://`, `socks5h://`). Absent or empty
    /// goes direct.
    pub proxy: Slice,
    /// The hosts `proxy` does not apply to, in the `no_proxy` syntax.
    pub no_proxy: Slice,
    /// Whether the proxy is taken from `http_proxy`, `https_proxy`,
    /// `all_proxy` and `no_proxy` when `proxy` is absent. False by default.
    pub proxy_from_environment: bool,
    /// What resolves host names; null takes the platform's resolver.
    pub resolver: Option<ResolveCallback>,
    /// Passed to `resolver` as is.
    pub resolver_context: *mut std::ffi::c_void,
    /// The most TLS sessions kept to resume with. Zero takes the default, 64.
    pub max_tls_sessions: u32,
    /// Whether TLS sessions are never resumed.
    pub disable_tls_resumption: bool,
    /// Whether `Alt-Svc` is ignored rather than followed to HTTP/3.
    pub disable_alt_svc: bool,
    /// How many times a failed request is sent again. Zero, the default,
    /// never retries.
    pub max_retries: u32,
    /// Whether a non-idempotent request (a `POST`) is retried too.
    pub retry_non_idempotent: bool,
    /// The statuses that are retried. Null takes the default, 429 and 503;
    /// non-null with a count of zero retries none.
    pub retry_statuses: *const u16,
    /// How many entries `retry_statuses` holds.
    pub retry_status_count: usize,
    /// In seconds, the first backoff. Zero takes the default, 0.1; a
    /// negative value waits none.
    pub retry_backoff: f64,
    /// In seconds, the longest backoff. Zero takes the default, 10; a
    /// negative value waits none.
    pub retry_max_backoff: f64,
    /// In seconds, the longest `Retry-After` waited for. Zero takes the
    /// default, 60; a negative value waits for none.
    pub retry_max_retry_after: f64,
    /// The credentials to answer a `401` with, by origin.
    pub credentials: *const OriginCredentials,
    /// How many entries `credentials` holds.
    pub credential_count: usize,
    /// Whether Basic authentication may go over plaintext HTTP.
    pub basic_over_plaintext: bool,
    /// In seconds, how long `Expect: 100-continue` waits. Zero takes the
    /// default, 1; a negative value sends the content at once.
    pub expect_timeout: f64,
    /// Asked before each redirect is followed; null follows every one.
    pub redirect_policy: Option<RedirectCallback>,
    /// Passed to `redirect_policy` as is.
    pub redirect_context: *mut std::ffi::c_void,
    /// What the client's connections act as, a `soyokaze_role_t`: zero, the
    /// default, is a user agent; `SOYOKAZE_ROLE_PROXY` neither adds
    /// `Accept-Encoding` nor decodes responses. See
    /// [`ClientConfig::role`](crate::api::client::ClientConfig::role).
    pub role: i32,
}

/// An origin and the Unix socket that reaches it, for
/// [`ClientConfig::unix_sockets`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OriginPath {
    /// An `http` or `https` URL whose origin the socket stands for.
    pub origin: Slice,
    /// The socket's path.
    pub path: Slice,
}

/// An origin and the credentials to answer its challenges with, for
/// [`ClientConfig::credentials`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OriginCredentials {
    /// An `http` or `https` URL whose origin the credentials are for.
    pub origin: Slice,
    /// The username.
    pub username: Slice,
    /// The password.
    pub password: Slice,
}

/// Resolves `host` for a client: writes the addresses, as IP literals
/// separated by newlines, into the `out_capacity` octets at `out`, and
/// returns how many octets it wrote, or a negative number when the name
/// does not resolve. Called on a blocking thread, from any thread at once.
pub type ResolveCallback = extern "C" fn(context: *mut std::ffi::c_void, host: *const u8, host_len: usize, port: u16, out: *mut u8, out_capacity: usize) -> i64;

/// Decides whether a redirect is followed: `from` and `to` are borrowed for
/// the call, `method` is a `soyokaze_method_t`. Called from the client's
/// runtime, from any thread at once; it must not block.
pub type RedirectCallback = extern "C" fn(context: *mut std::ffi::c_void, from: *const URL, to: *const URL, status: u16, method: i32, hop: u32) -> bool;

/// Told an interim (1xx) response to a request as it arrives, ahead of the
/// final one: `response` is borrowed for the call. Called from the client's
/// runtime, on the task reading the connection; it must not block.
pub type InterimCallback = extern "C" fn(context: *mut std::ffi::c_void, response: *const Message);

/// Has the interim (1xx) responses to `message`, a request about to be
/// sent, handed to `callback` as they arrive, ahead of the final response
/// that `soyokaze_client_send` or `soyokaze_client_request` returns;
/// see [`Message::interim`]. A null `callback` takes the request's interim
/// delivery off, which on a request a server received also stops what the
/// next hop sends from being passed back to that server's client. Returns
/// false for a null message.
///
/// The connection holds the callback for as long as it holds the request's
/// stream, which can outlast the send that gave up on it (a timeout), so
/// `context` must stay valid until that connection is closed, or the client
/// that opened it freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_set_interim_callback(
    message: Option<&mut Message>,
    callback: Option<InterimCallback>,
    context: *mut std::ffi::c_void,
) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(message) = message else {
            return false;
        };

        let context = Context(context);
        message.interim = callback.map(|callback| {
            crate::types::Interim::hook(move |response| {
                let context = context;
                let response = Message::from(response);
                callback(context.0, &response);
            })
        });
        true
    })
}

/// A C callback's `context`, which the caller promised may be reached from
/// any thread at once.
#[derive(Clone, Copy)]
pub struct Context(pub *mut std::ffi::c_void);

// SAFETY: the pointer is only handed back to the C callback it came with,
// and the caller promised, by setting the callback on a client that runs on
// many threads, that the callback may be called with it from any of them at
// once.
unsafe impl Send for Context {}
// SAFETY: as above.
unsafe impl Sync for Context {}

/// A [`ResolveCallback`] as a [`Resolver`](crate::api::client::Resolver).
pub struct CallbackResolver {
    /// The callback.
    pub callback: ResolveCallback,
    /// Its context.
    pub context: Context,
}

impl CallbackResolver {
    /// The most octets of addresses one call may write.
    pub const CAPACITY: usize = 4096;

    /// Reads what the callback wrote: IP literals, one per line, blank
    /// lines skipped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`](crate::errors::Error::IO) for text that is not
    /// UTF-8 or a line that is not an IP address.
    pub fn addresses(text: &[u8], port: u16) -> Result<Vec<std::net::SocketAddr>, crate::errors::Error> {
        let text = std::str::from_utf8(text).map_err(|_| crate::errors::Error::IO(std::io::Error::other("the resolver wrote text that is not UTF-8")))?;
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                line.parse::<std::net::IpAddr>()
                    .map(|address| std::net::SocketAddr::new(address, port))
                    .map_err(|_| crate::errors::Error::IO(std::io::Error::other("the resolver wrote something that is not an IP address")))
            })
            .collect()
    }
}

/// One [`ResolveCallback`] call handed to a blocking thread and not yet
/// returned, counted in [`soyokaze_client_callbacks_in_flight`] for as long
/// as this is held.
///
/// A resolve runs on a blocking thread, which nothing can cancel: a request
/// given up on, under a timeout or because its caller went away, returns
/// while the callback goes on running, and may still be called after the
/// client is freed. The count is taken before the call is queued and given
/// back once it has returned, or once it is dropped without having run, so
/// a caller can tell when nothing will call into its resolver again.
pub struct ResolverCall(());

impl ResolverCall {
    /// How many resolver calls, across every client in the process, are
    /// queued or running.
    pub fn count() -> &'static std::sync::atomic::AtomicUsize {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        &COUNT
    }

    /// Counts one more call, until the result is dropped.
    pub fn enter() -> Self {
        Self::count().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(())
    }
}

impl Drop for ResolverCall {
    fn drop(&mut self) {
        Self::count().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many client resolver callbacks are queued or running, across every
/// client in the process.
///
/// A callback is counted from just before it is queued on a blocking thread
/// until the C function has returned. A resolve outlives a request given up
/// on, and can outlive [`soyokaze_client_free`]: what the callback calls
/// into must be kept until this is zero.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_callbacks_in_flight() -> usize {
    crate::ffi::Guard::run(move || ResolverCall::count().load(std::sync::atomic::Ordering::SeqCst))
}

impl crate::api::client::Resolver for CallbackResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, crate::errors::Error>> + Send + 'a>> {
        let callback = self.callback;
        let context = self.context;
        let host = host.to_owned();

        Box::pin(async move {
            let call = ResolverCall::enter();
            let written = tokio::task::spawn_blocking(move || {
                let _call = call;
                let context = context;
                let mut out = vec![0u8; Self::CAPACITY];
                let written = callback(context.0, host.as_ptr(), host.len(), port, out.as_mut_ptr(), out.len());
                usize::try_from(written).ok().filter(|written| *written <= out.len()).map(|written| {
                    out.truncate(written);
                    out
                })
            })
            .await
            .map_err(|_| crate::errors::Error::IO(std::io::Error::other("the resolver did not finish")))?;

            let text = written.ok_or_else(|| crate::errors::Error::IO(std::io::Error::other("the resolver found no address")))?;
            Self::addresses(&text, port)
        })
    }
}

impl ClientConfig {
    /// The configuration a null pointer stands for.
    pub const DEFAULT: Self = Self {
        versions: std::ptr::null(),
        version_count: 0,
        limits: std::ptr::null(),
        secure: true,
        cookies: true,
        hsts: true,
        roots: std::ptr::null(),
        root_count: 0,
        tls: std::ptr::null(),
        ech: std::ptr::null(),
        ech_count: 0,
        max_informational_responses: crate::api::client::ClientConfig::MAX_INFORMATIONAL_RESPONSES,
        request_timeout: crate::api::client::ClientConfig::REQUEST_TIMEOUT,
        connection_attempt_delay: crate::api::client::ClientConfig::CONNECTION_ATTEMPT_DELAY,
        max_redirects: 0,
        disable_pool: false,
        pool_idle_per_origin: crate::api::pool::PoolLimits::PER_ORIGIN as u32,
        pool_idle_total: crate::api::pool::PoolLimits::TOTAL as u32,
        pool_idle_timeout: crate::api::pool::PoolLimits::IDLE_TIMEOUT,
        total_timeout: 0.0,
        identity: std::ptr::null(),
        unix_sockets: std::ptr::null(),
        unix_socket_count: 0,
        proxy: Slice::ABSENT,
        no_proxy: Slice::ABSENT,
        proxy_from_environment: false,
        resolver: None,
        resolver_context: std::ptr::null_mut(),
        max_tls_sessions: 0,
        disable_tls_resumption: false,
        disable_alt_svc: false,
        max_retries: 0,
        retry_non_idempotent: false,
        retry_statuses: std::ptr::null(),
        retry_status_count: 0,
        retry_backoff: 0.0,
        retry_max_backoff: 0.0,
        retry_max_retry_after: 0.0,
        credentials: std::ptr::null(),
        credential_count: 0,
        basic_over_plaintext: false,
        expect_timeout: 0.0,
        redirect_policy: None,
        redirect_context: std::ptr::null_mut(),
        role: 0,
    };

    /// The [`Client`] this configures.
    ///
    /// `None` when an entry is unusable: a number that names no version, a
    /// null root, a TLS list that is not UTF-8, an ECH host that is null
    /// or not UTF-8, a proxy that is not a proxy URL, or a Unix socket or
    /// credentials entry whose text is absent or not UTF-8, or a role that
    /// names none.
    ///
    /// # Safety
    ///
    /// Every pointer in the struct must either be null or point to its stated
    /// number of readable elements, themselves valid.
    pub unsafe fn build(&self) -> Option<Client> {
        let mut config =
            crate::api::client::ClientConfig { secure: self.secure, cookies: self.cookies, hsts: self.hsts, ..crate::api::client::ClientConfig::default() };

        config.request_timeout = Double::parse(self.request_timeout, config.request_timeout);
        config.total_timeout = Double::parse(self.total_timeout, config.total_timeout);
        config.connection_attempt_delay = Double::parse(self.connection_attempt_delay, config.connection_attempt_delay);
        config.pool.idle_timeout = Double::parse(self.pool_idle_timeout, config.pool.idle_timeout);

        if self.max_informational_responses != 0 {
            config.max_informational_responses = self.max_informational_responses;
        }

        config.max_redirects = self.max_redirects;

        if self.disable_pool {
            config.pool.per_origin = 0;
        } else {
            if self.pool_idle_per_origin != 0 {
                config.pool.per_origin = self.pool_idle_per_origin as usize;
            }
            if self.pool_idle_total != 0 {
                config.pool.total = self.pool_idle_total as usize;
            }
        }

        // Infinity is a duration no connection outlives, and so the same as
        // the crate's zero, which keeps a connection until the caps or the
        // peer close it.
        if config.pool.idle_timeout.is_infinite() {
            config.pool.idle_timeout = 0.0;
        }

        // SAFETY: the caller promises `self.versions` is null or points to
        // `self.version_count` readable `i32`s that outlive this call.
        let versions = unsafe { Version::read_all(self.versions, self.version_count) }?;
        if !versions.is_empty() {
            config.versions = versions;
        }

        // SAFETY: the caller of this method promises `self.limits` is null or
        // points to a readable `ClientLimits`.
        if let Some(limits) = unsafe { self.limits.as_ref() } {
            config.limits = limits.parse();
        }

        // Null keeps the platform store, so it is told apart from an empty
        // list here, before the array is read.
        if !self.roots.is_null() {
            // SAFETY: `roots` points to `root_count` slices, each pointing to
            // its stated number of readable octets, as the caller promises.
            let roots = unsafe { Slice::array(self.roots, self.root_count) };
            // SAFETY: as above.
            config.roots = Some(roots.iter().map(|slice| unsafe { Slice::borrow(slice.data, slice.len) }.map(<[u8]>::to_vec)).collect::<Option<_>>()?);
        }

        // SAFETY: the caller of this method promises `self.tls` is null or
        // points to a readable `TLSConfig`.
        if let Some(tls) = unsafe { self.tls.as_ref() } {
            // SAFETY: the caller of this method promises the slices `tls` holds
            // are null or point to their stated number of readable octets.
            config.tls = unsafe { tls.parse() }?;
        }

        // SAFETY: `ech` is null or points to `ech_count` entries, as the
        // caller promises.
        for entry in unsafe { Slice::array(self.ech, self.ech_count) } {
            // SAFETY: each entry's host and list point to their stated number
            // of readable octets, as the caller promises.
            let (host, list) = unsafe { (Slice::borrow_text(entry.host.data, entry.host.len)?, Slice::borrow(entry.config_list.data, entry.config_list.len)?) };
            config.ech.insert(host.to_owned(), list.to_vec());
        }

        // SAFETY: the caller of this method promises every pointer the
        // fields below hold is null or valid for what it is read as.
        unsafe { self.build_features(&mut config) }?;

        Some(Client::new(config))
    }

    /// Reads the fields added after 0.8.1 into `config`.
    ///
    /// # Safety
    ///
    /// As [`ClientConfig::build`].
    pub unsafe fn build_features(&self, config: &mut crate::api::client::ClientConfig) -> Option<()> {
        // SAFETY: the caller promises `identity` is null or a live handle.
        if let Some(identity) = unsafe { self.identity.as_ref() } {
            config.identity = Some(identity.clone());
        }

        // SAFETY: `unix_sockets` points to `unix_socket_count` entries whose
        // slices are valid, as the caller promises.
        for entry in unsafe { Slice::array(self.unix_sockets, self.unix_socket_count) } {
            // SAFETY: as above.
            let (origin, path) = unsafe { (Slice::borrow_text(entry.origin.data, entry.origin.len)?, Slice::borrow_text(entry.path.data, entry.path.len)?) };
            config.unix_sockets.insert(origin.to_owned(), std::path::PathBuf::from(path));
        }

        // SAFETY: the caller promises `proxy` is absent or valid.
        if let Some(proxy) = unsafe { Slice::borrow_text(self.proxy.data, self.proxy.len) }.filter(|proxy| !proxy.trim_ascii().is_empty()) {
            config.proxy = Some(crate::proxy::Proxy::parse(proxy).ok()?);
        } else if !self.proxy.is_absent() && self.proxy.len != 0 {
            return None;
        }
        // SAFETY: the caller promises `no_proxy` is absent or valid.
        if let Some(list) = unsafe { Slice::borrow_text(self.no_proxy.data, self.no_proxy.len) } {
            config.no_proxy = crate::proxy::NoProxy::parse(list);
        } else if !self.no_proxy.is_absent() {
            // Passed over, it would send to the proxy what was to go direct.
            return None;
        }
        config.proxy_from_environment = self.proxy_from_environment;

        if let Some(callback) = self.resolver {
            config.resolver = std::sync::Arc::new(CallbackResolver { callback, context: Context(self.resolver_context) });
        }

        if self.max_tls_sessions != 0 {
            config.max_tls_sessions = self.max_tls_sessions as usize;
        }
        if self.disable_tls_resumption {
            config.max_tls_sessions = 0;
        }
        config.alt_svc = !self.disable_alt_svc;

        config.retry.max_retries = self.max_retries;
        config.retry.idempotent_only = !self.retry_non_idempotent;
        if !self.retry_statuses.is_null() {
            // SAFETY: the caller promises `retry_statuses` points to
            // `retry_status_count` readable numbers.
            config.retry.statuses = unsafe { Slice::array(self.retry_statuses, self.retry_status_count) }.to_vec();
        }
        config.retry.backoff = Double::parse(self.retry_backoff, config.retry.backoff);
        config.retry.max_backoff = Double::parse(self.retry_max_backoff, config.retry.max_backoff);
        config.retry.max_retry_after = Double::parse(self.retry_max_retry_after, config.retry.max_retry_after);

        // SAFETY: `credentials` points to `credential_count` entries whose
        // slices are valid, as the caller promises.
        for entry in unsafe { Slice::array(self.credentials, self.credential_count) } {
            // SAFETY: as above.
            let (origin, username, password) = unsafe {
                (
                    Slice::borrow_text(entry.origin.data, entry.origin.len)?,
                    Slice::borrow_text(entry.username.data, entry.username.len)?,
                    Slice::borrow_text(entry.password.data, entry.password.len)?,
                )
            };
            config.credentials.insert(origin.to_owned(), crate::auth::Credentials::new(username, password));
        }
        config.basic_over_plaintext = self.basic_over_plaintext;
        config.expect_timeout = Double::parse(self.expect_timeout, config.expect_timeout);

        if let Some(callback) = self.redirect_policy {
            let context = Context(self.redirect_context);
            config.redirect_policy = Some(std::sync::Arc::new(move |redirect: &crate::api::client::Redirect<'_>| {
                let context = context;
                callback(context.0, redirect.from, redirect.to, redirect.status, redirect.method.code(), redirect.hop)
            }));
        }

        config.role = Role::from_code(self.role)?;

        Some(())
    }
}

/// The configuration a null pointer stands for, to be adjusted and passed to
/// [`soyokaze_client_new`].
///
/// Starting from this rather than from a zeroed struct is what keeps a caller
/// working when fields are added.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_config_default() -> ClientConfig {
    crate::ffi::Guard::run(move || ClientConfig::DEFAULT)
}

/// Builds a [`Client`].
///
/// A null `config` takes [`ClientConfig::DEFAULT`]. Returns null when the
/// configuration holds an unusable entry.
///
/// # Safety
///
/// `config` must either be null or point to a readable [`ClientConfig`] whose
/// own pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_new(config: Option<&ClientConfig>) -> *mut Client {
    crate::ffi::Guard::run(move || {
        let config = config.copied().unwrap_or(ClientConfig::DEFAULT);

        // SAFETY: the caller promises every pointer `config` holds is null or valid
        // for what it is read as, which is what `ClientConfig::build` asks.
        match unsafe { config.build() } {
            Some(client) => Box::into_raw(Box::new(client)),
            None => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`Client`].
///
/// # Safety
///
/// `client` must come from [`soyokaze_client_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_free(client: *mut Client) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `client` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(client) }
    })
}

/// Per-request settings for [`soyokaze_client_send_with`]: the C half of
/// [`RequestOptions`].
///
/// Each field overrides the client's own for one request. Zero takes the
/// client's value, and a negative one is the crate's zero (no bound), as
/// every `double` in a configuration struct does.
///
/// [`RequestOptions`]: crate::api::client::RequestOptions
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RequestOptions {
    /// In seconds, how long each exchange may take up to its response's
    /// head: [`RequestOptions::timeout`](crate::api::client::RequestOptions::timeout).
    pub timeout: f64,
    /// In seconds, how long the whole request may take up to the last octet
    /// of the response body:
    /// [`RequestOptions::total_timeout`](crate::api::client::RequestOptions::total_timeout).
    pub total_timeout: f64,
}

impl RequestOptions {
    /// What a null pointer stands for: the client's own values.
    pub const DEFAULT: Self = Self { timeout: 0.0, total_timeout: 0.0 };

    /// The [`RequestOptions`] this stands for.
    ///
    /// [`RequestOptions`]: crate::api::client::RequestOptions
    pub fn parse(&self) -> crate::api::client::RequestOptions {
        crate::api::client::RequestOptions { timeout: Double::optional(self.timeout), total_timeout: Double::optional(self.total_timeout) }
    }

    /// Sends `request` with these options and writes the response to `out`:
    /// the body of [`soyokaze_client_send`] and [`soyokaze_client_send_with`],
    /// run under their guard.
    ///
    /// `request` is consumed whatever happens. A missing runtime, client,
    /// request or `out`, or a message that is not a request, is refused with
    /// [`Status::Invalid`].
    ///
    /// # Safety
    ///
    /// `request` must either be null or be a message handle from
    /// `Box::into_raw` that the caller owns and hands over here.
    pub unsafe fn send(
        &self,
        runtime: Option<&Runtime>,
        client: Option<&Client>,
        request: *mut Message,
        out: Option<&mut MaybeUninit<*mut Message>>,
        error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
    ) -> Status {
        // SAFETY: `request` is not null, and the caller promises it is a message
        // handle from `Box::into_raw` that it hands over here.
        let request = (!request.is_null()).then(|| *unsafe { Box::from_raw(request) });

        let (Some(runtime), Some(client), Some(request)) = (runtime, client, request.and_then(|message| Request::try_from(message).ok())) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(client.send_with(request, self.parse()));
        ErrorHandle::complete(out, error, result.map(|response| Box::into_raw(Box::new(Message::from(response)))))
    }
}

/// The options a null pointer stands for, to be adjusted and passed to
/// [`soyokaze_client_send_with`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_request_options_default() -> RequestOptions {
    crate::ffi::Guard::run(move || RequestOptions::DEFAULT)
}

/// Sends one request and hands back the response: [`Client::send`].
///
/// `request` is a request message whose target is the absolute URL to fetch;
/// it is consumed whatever happens — the caller must not free it. A null
/// `request`, or a message that is not a request, is refused with
/// [`Status::Invalid`].
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed, `request`
/// must either be null or be a message handle the caller owns, and `out` must
/// be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_send(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    request: *mut Message,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller's promises are the ones `RequestOptions::send`
        // asks for.
        unsafe { RequestOptions::DEFAULT.send(runtime, client, request, out, error) }
    })
}

/// [`soyokaze_client_send`] with per-request `options`: [`Client::send_with`].
/// A null `options` takes the client's own values.
///
/// # Safety
///
/// As [`soyokaze_client_send`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_send_with(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    request: *mut Message,
    options: Option<&RequestOptions>,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller's promises are the ones `RequestOptions::send`
        // asks for.
        unsafe { options.copied().unwrap_or(RequestOptions::DEFAULT).send(runtime, client, request, out, error) }
    })
}

/// A `GET` of `url`: [`Client::get`].
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed, `url` must
/// point to `url_len` readable octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_get(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    url: *const u8,
    url_len: usize,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `url` is null or points to `url_len` readable
        // octets, which outlive this call.
        let Some(url) = (unsafe { Slice::borrow_text(url, url_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let request = Box::into_raw(Box::new(Message::from(Request::new(Method::GET, url))));
        // SAFETY: `request` was just made by `Box::into_raw`, and `out` and `error`
        // come from this call's own caller, so the contract of
        // `soyokaze_client_send` holds.
        unsafe { soyokaze_client_send(runtime, client, request, out, error) }
    })
}

/// Opens a connection for a URL, taking the transport from its scheme.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_open(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    url: Option<&URL>,
    out: Option<&mut MaybeUninit<*mut ConnectionHandle>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(client), Some(url)) = (runtime, client, url) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(client.open(url));
        ErrorHandle::complete(out, error, result.map(ConnectionHandle::into_raw))
    })
}

/// Opens a connection to a host on a given port.
///
/// The port decides the transport, and so which versions are available.
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed, `host` must
/// point to `host_len` readable octets, `port` must point to a readable [`Port`]
/// whose own pointers are valid, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_connect(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    host: *const u8,
    host_len: usize,
    port: Option<&Port>,
    out: Option<&mut MaybeUninit<*mut ConnectionHandle>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(client), Some(host), Some(port)) = (
            runtime,
            client,
            // SAFETY: the caller promises `host` is null or points to `host_len`
            // readable octets, which outlive this call.
            unsafe { Slice::borrow_text(host, host_len) },
            port,
        ) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises the path a `port` holds is null or points to
        // `path_len` readable octets.
        let Some(port) = (unsafe { port.parse() }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(client.connect(host, port));
        ErrorHandle::complete(out, error, result.map(ConnectionHandle::into_raw))
    })
}

/// Sends a request over an open connection and waits for the response.
///
/// Informational (1xx) responses are read past. `request` is consumed — the
/// caller must not free it. [`soyokaze_connection_interrupt`] makes the wait
/// give up with [`Status::Closed`].
///
/// # Safety
///
/// `runtime`, `client`, `connection` and `request` must be handles that have not
/// been freed, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_request(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    connection: *mut ConnectionHandle,
    request: *mut Message,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        if request.is_null() {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        // SAFETY: `request` is not null, and the caller promises it is a message
        // handle from `Box::into_raw` that it hands over here.
        let request = *unsafe { Box::from_raw(request) };

        // SAFETY: the caller promises `connection` is null or a live handle with no
        // other call but an interrupt running on it.
        let (Some(runtime), Some(client), Some((connection, interrupt))) = (runtime, client, unsafe { ConnectionHandle::parts(connection) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(interrupt.guard(client.request(connection, request)));
        ErrorHandle::complete(out, error, result.map(|response| Box::into_raw(Box::new(response))))
    })
}

/// Opens a WebSocket connection.
///
/// The handshake follows whichever version is negotiated: an HTTP/1.1
/// upgrade, or extended CONNECT over HTTP/2 and HTTP/3. The socket carries
/// its runtime with it, so the WebSocket calls take none — but `runtime`
/// must outlive the socket.
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed, `url`
/// must point to `url_len` readable octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_websocket(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    url: *const u8,
    url_len: usize,
    out: Option<&mut MaybeUninit<*mut WebSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `url` is null or points to `url_len` readable
        // octets, which outlive this call.
        let (Some(runtime), Some(client), Some(url)) = (runtime, client, unsafe { Slice::borrow_text(url, url_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(client.websocket(url));
        ErrorHandle::complete(out, error, result.map(|connection| WebSocket::into_raw(connection, runtime.0.handle().clone())))
    })
}

/// [`soyokaze_client_websocket`], with fields of the caller's own and
/// subprotocols to offer: [`Client::websocket_with`].
///
/// `headers` is borrowed and copied; null adds none. `protocols` holds
/// `protocol_count` subprotocols, most preferred first.
///
/// # Safety
///
/// As [`soyokaze_client_websocket`]; `headers` must be null or a live
/// handle, and `protocols` null or `protocol_count` readable slices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_websocket_with(
    runtime: Option<&Runtime>,
    client: Option<&Client>,
    url: *const u8,
    url_len: usize,
    headers: Option<&crate::types::Headers>,
    protocols: *const Slice,
    protocol_count: usize,
    out: Option<&mut MaybeUninit<*mut WebSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `url` is null or points to `url_len` readable
        // octets, which outlive this call.
        let (Some(runtime), Some(client), Some(url), Some(out)) = (runtime, client, unsafe { Slice::borrow_text(url, url_len) }, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `protocols` is null or points to
        // `protocol_count` slices, each valid.
        let protocols: Option<Vec<String>> = unsafe { Slice::array(protocols, protocol_count) }
            .iter()
            .map(|protocol| unsafe { Slice::borrow_text(protocol.data, protocol.len) }.map(str::to_owned))
            .collect();
        let Some(protocols) = protocols else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let options = crate::websocket::WebSocketOptions { headers: headers.cloned().unwrap_or_default(), protocols };
        let result = runtime.block_on(client.websocket_with(url, &options));
        ErrorHandle::complete(out, error, result.map(|connection| WebSocket::into_raw(connection, runtime.0.handle().clone())))
    })
}

/// Forgets every HTTP/3 alternative the client learnt from `Alt-Svc`, as
/// [`AltSvcCache::clear`](crate::altsvc::AltSvcCache::clear) does.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_clear_alternatives(client: Option<&Client>) {
    crate::ffi::Guard::run(move || {
        if let Some(cache) = client.and_then(|client| client.alternatives.as_ref()) {
            cache.clear();
        }
    })
}

/// Tells the client its network changed: alternatives learnt on the old
/// network are dropped
/// ([`AltSvcCache::network_changed`](crate::altsvc::AltSvcCache::network_changed)),
/// and so are the TLS sessions it kept.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_network_changed(client: Option<&Client>) {
    crate::ffi::Guard::run(move || {
        let Some(client) = client else {
            return;
        };
        client.network_changed();
    })
}

/// How many HTTP/3 alternatives the client remembers.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_alternative_count(client: Option<&Client>) -> usize {
    crate::ffi::Guard::run(move || client.and_then(|client| client.alternatives.as_ref()).map_or(0, |cache| cache.len()))
}

/// The version the connection settled on.
///
/// A null `connection` reads as [`Version::V1_1`].
///
/// # Safety
///
/// `connection` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_version(connection: *const ConnectionHandle) -> Version {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle no call
        // is changing.
        unsafe { ConnectionHandle::connection(connection) }.map_or(Version::V1_1, |connection| connection.version())
    })
}

/// What this end of the connection is doing on it.
///
/// One of the `soyokaze_role_t` numbers; a null `connection` reads as
/// [`Role::UserAgent`], which is what a connection this library hands a C
/// caller from the client side is.
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_role(connection: *const ConnectionHandle) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle no call
        // is changing.
        match unsafe { ConnectionHandle::connection(connection) } {
            Some(connection) => Role::build(connection.role()),
            None => Role::build(Role::UserAgent),
        }
    })
}

/// The connection's identifier, owned by the caller.
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_id(connection: *const ConnectionHandle) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle no call
        // is changing.
        match unsafe { ConnectionHandle::connection(connection) } {
            Some(connection) => Buffer::new(connection.id().0.to_vec()),
            None => Buffer::EMPTY,
        }
    })
}

/// The address the peer connected from, and its port, as text.
///
/// Empty on a client connection, and on one over a Unix socket, whose accepted
/// address names nothing. This is what every request the connection receives is
/// stamped with. Free the result with [`soyokaze_buffer_free`].
///
/// [`soyokaze_buffer_free`]: crate::ffi::soyokaze_buffer_free
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_client(connection: *const ConnectionHandle) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle no call
        // is changing.
        match unsafe { ConnectionHandle::connection(connection) }.and_then(Connection::client) {
            Some(client) => Buffer::new(client.to_string().into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// Sends one message over an open connection, without waiting for anything
/// back.
///
/// This is the raw half of [`soyokaze_client_request`], for pipelining
/// requests or streaming responses by hand. On HTTP/2 and HTTP/3 a response
/// must carry the stream identifier of the request it answers, set with
/// `soyokaze_message_set_stream_id`. `message` is consumed — the caller must
/// not free it. [`soyokaze_connection_interrupt`] makes the wait give up with
/// [`Status::Closed`].
///
/// # Safety
///
/// `runtime` and `connection` must be handles that have not been freed, and
/// `message` must be a message handle the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_send(
    runtime: Option<&Runtime>,
    connection: *mut ConnectionHandle,
    message: *mut Message,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        if message.is_null() {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        // SAFETY: `message` is not null, and the caller promises it is a message
        // handle from `Box::into_raw` that it hands over here.
        let message = *unsafe { Box::from_raw(message) };

        // SAFETY: the caller promises `connection` is null or a live handle with no
        // other call but an interrupt running on it.
        let (Some(runtime), Some((connection, interrupt))) = (runtime, unsafe { ConnectionHandle::parts(connection) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(interrupt.guard(connection.send(message)));
        ErrorHandle::conclude(error, result)
    })
}

/// Receives the next message from an open connection.
///
/// Unlike [`soyokaze_client_request`], informational (1xx) responses are
/// handed over rather than read past. [`soyokaze_connection_interrupt`] makes
/// the wait give up with [`Status::Closed`].
///
/// # Safety
///
/// `runtime` and `connection` must be handles that have not been freed, and
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_receive(
    runtime: Option<&Runtime>,
    connection: *mut ConnectionHandle,
    out: Option<&mut MaybeUninit<*mut Message>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `connection` is null or a live handle with no
        // other call but an interrupt running on it.
        let (Some(runtime), Some((connection, interrupt))) = (runtime, unsafe { ConnectionHandle::parts(connection) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(interrupt.guard(connection.receive()));
        ErrorHandle::complete(out, error, result.map(|message| Box::into_raw(Box::new(message))))
    })
}

/// Opens a WebSocket over an already-open connection and takes it over.
///
/// The client-side counterpart of a server accepting one. The connection is
/// consumed whether the handshake succeeds or not — the caller must not free
/// or use it again. The socket carries its runtime with it, but `runtime`
/// must outlive the socket.
///
/// [`soyokaze_connection_interrupt`] may be made on the handle while the
/// handshake waits, but not once this has returned; a thread that cannot
/// tell uses a [`soyokaze_connection_interrupter`].
///
/// # Safety
///
/// `runtime` must be a handle that has not been freed, `connection` must be
/// one the caller owns, `authority` and `target` must point to their stated
/// number of readable octets, `limits` must be null or readable, and `out`
/// must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_open_websocket(
    runtime: Option<&Runtime>,
    connection: *mut ConnectionHandle,
    authority: *const u8,
    authority_len: usize,
    target: *const u8,
    target_len: usize,
    limits: Option<&crate::ffi::types::Limits>,
    out: Option<&mut MaybeUninit<*mut WebSocket>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // Freed as this returns, and not before: an interrupt may read the
        // flag in the handle for as long as the handshake waits.
        // SAFETY: the caller promises `connection` is null or a live handle from
        // `Box::into_raw` with no call running on it, which it hands over here.
        let _handle = unsafe { Owned::from_raw(connection) };

        // SAFETY: `connection` is null or the live handle `_handle` keeps, with
        // no other call but an interrupt running on it.
        let Some((connection, interrupt)) = (unsafe { ConnectionHandle::take(connection) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let (Some(runtime), Some(authority), Some(target)) = (
            runtime,
            // SAFETY: the caller promises `authority` is null or points to
            // `authority_len` readable octets, which outlive this call.
            unsafe { Slice::borrow_text(authority, authority_len) },
            // SAFETY: the caller promises `target` is null or points to
            // `target_len` readable octets, which outlive this call.
            unsafe { Slice::borrow_text(target, target_len) },
        ) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let limits = crate::ffi::types::Limits::parse_or_default(limits);

        let result = runtime.block_on(interrupt.guard(connection.open_websocket(authority, target, limits)));
        ErrorHandle::complete(out, error, result.map(|socket| WebSocket::into_raw(socket, runtime.0.handle().clone())))
    })
}

/// Whether another message may go over the connection.
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_reusable(connection: *const ConnectionHandle) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle no call
        // is changing.
        unsafe { ConnectionHandle::connection(connection) }.is_some_and(|connection| connection.reusable())
    })
}

/// Closes the connection, leaving the handle to be freed.
///
/// Runs whether or not the connection was interrupted, so an interrupted one
/// is still shut down in as orderly a way as it can be.
///
/// # Safety
///
/// `runtime` and `connection` must be handles that have not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_close(runtime: Option<&Runtime>, connection: *mut ConnectionHandle) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle with no
        // other call but an interrupt running on it.
        if let (Some(runtime), Some((connection, _))) = (runtime, unsafe { ConnectionHandle::parts(connection) }) {
            runtime.block_on(connection.close());
        }
    })
}

/// Makes a call waiting on the connection give up.
///
/// The one call that may be made on a connection while another call on it is
/// still running, from any thread. The call that is waiting — a send, a
/// receive, a request or a WebSocket handshake — returns [`Status::Closed`],
/// and so does every one made afterwards. The work it gave up may have
/// stopped partway through a message, so the connection is then fit only to
/// be closed with [`soyokaze_connection_close`] and freed.
///
/// Interrupting frees nothing: the handle must still not be freed until the
/// interrupted call has returned.
///
/// # Safety
///
/// `connection` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_interrupt(connection: *const ConnectionHandle) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle; only
        // its flag is borrowed, which any number of threads may share.
        if let Some(interrupt) = unsafe { ConnectionHandle::interrupt(connection) } {
            interrupt.raise();
        }
    })
}

/// An [`Interrupter`] for `connection`, freed with
/// [`soyokaze_interrupter_free`]; null for a null connection.
///
/// [`soyokaze_connection_interrupt`] reaches through the connection's handle,
/// which [`soyokaze_connection_open_websocket`] frees as it returns. A thread
/// that cannot be sure the call has not returned takes one of these before
/// the call and raises it instead.
///
/// # Safety
///
/// `connection` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_interrupter(connection: *const ConnectionHandle) -> *mut Interrupter {
    crate::ffi::Guard::run(move || {
        if connection.is_null() {
            return std::ptr::null_mut();
        }

        // SAFETY: `connection` is not null, and the caller promises it is a
        // live handle. Only the flag is borrowed, never the whole struct, so
        // this does not overlap the `&mut` a waiting call holds.
        let interrupt = Arc::clone(unsafe { &(*connection).interrupt });
        Box::into_raw(Box::new(Interrupter(interrupt)))
    })
}

/// Makes a call waiting on the connection `interrupter` came from give up, as
/// [`soyokaze_connection_interrupt`] does. May be made at any time, from any
/// thread, whether or not the connection's handle still exists; once the
/// handshake that consumed it has succeeded there is nothing left to
/// interrupt, and this does nothing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_interrupter_raise(interrupter: Option<&Interrupter>) {
    crate::ffi::Guard::run(move || {
        if let Some(interrupter) = interrupter {
            interrupter.0.raise();
        }
    })
}

/// Releases an [`Interrupter`].
///
/// # Safety
///
/// `interrupter` must come from [`soyokaze_connection_interrupter`] and not
/// have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_interrupter_free(interrupter: *mut Interrupter) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `interrupter` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(interrupter) }
    })
}

/// Releases a connection.
///
/// Does not close it; call [`soyokaze_connection_close`] first to shut it down
/// in an orderly way.
///
/// # Safety
///
/// `connection` must be a handle the caller owns and has not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_free(connection: *mut ConnectionHandle) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `connection` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(connection) }
    })
}

/// The byte stream underneath one exchange, from C: what
/// [`soyokaze_connection_tunnel`] hands back for a `CONNECT` tunnel or any
/// other protocol that takes an exchange over.
///
/// Its two directions are kept apart, so one thread may read while another
/// writes.
pub struct Tunnel {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<crate::proxyprotocol::Rewind<Box<dyn crate::versions::connection::Transport>>>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<crate::proxyprotocol::Rewind<Box<dyn crate::versions::connection::Transport>>>>,
}

impl Tunnel {
    /// A tunnel over `transport`, reading `buffered` first.
    pub fn new(transport: Box<dyn crate::versions::connection::Transport>, buffered: Option<crate::versions::common::Buffer>) -> Self {
        let prefix = buffered.map_or_else(bytes::Bytes::new, |buffer| bytes::Bytes::copy_from_slice(buffer.as_slice()));
        let (reader, writer) = tokio::io::split(crate::proxyprotocol::Rewind::new(prefix, transport));
        Self { reader: tokio::sync::Mutex::new(reader), writer: tokio::sync::Mutex::new(writer) }
    }
}

/// Takes over the exchange `message` opened, for a tunnel:
/// [`AnyConnection::into_transport`]. `message` is the request on a server
/// — answer it with a `2xx` first — or the response on a client; the body is
/// taken off it, and is where the tunnel's first inbound octets come from.
///
/// HTTP/2 and HTTP/3 give up the message's stream alone, and the connection
/// handle stays the caller's, to carry on with its other streams. HTTP/1.x
/// gives up the whole connection: there the handle is consumed, whether
/// this succeeds or not, and must not be used or freed again.
///
/// # Safety
///
/// `connection` must be a handle the caller owns, with no other call
/// running on it, `message` must be a live message handle, and `out` must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_tunnel(
    connection: *mut ConnectionHandle,
    message: Option<&mut Message>,
    out: Option<&mut MaybeUninit<*mut Tunnel>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `connection` is null or a live handle
        // nothing else is using.
        let Some(shared) = (unsafe { ConnectionHandle::connection(connection) }).map(AnyConnection::share) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let connection = match shared {
            Some(shared) => Some(shared),
            // SAFETY: as above; HTTP/1.x gives the connection up, so the
            // handle is taken back here and is the caller's no longer.
            None => unsafe { Box::from_raw(connection) }.connection,
        };

        let (Some(connection), Some(message), Some(out)) = (connection, message, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = connection.into_transport(message).map(|(transport, buffered)| Box::into_raw(Box::new(Tunnel::new(transport, buffered))));
        ErrorHandle::complete(out, error, result)
    })
}

/// Reads what the tunnel carries next into `data`, up to `capacity`
/// octets, writing how many into `*read`; zero once the far end has
/// finished sending.
///
/// # Safety
///
/// `runtime` and `tunnel` must be handles that have not been freed, `data`
/// must point to `capacity` writable octets, and `read` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_tunnel_read(
    runtime: Option<&Runtime>,
    tunnel: Option<&Tunnel>,
    data: *mut u8,
    capacity: usize,
    read: Option<&mut MaybeUninit<usize>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(tunnel), Some(read)) = (runtime, tunnel, read) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        if data.is_null() {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        // SAFETY: `data` is not null, and the caller promises it points to
        // `capacity` writable octets nothing else is using.
        let into = unsafe { std::slice::from_raw_parts_mut(data, capacity) };
        let result = runtime.block_on(async {
            use tokio::io::AsyncReadExt;
            tunnel.reader.lock().await.read(into).await.map_err(crate::errors::Error::from)
        });
        ErrorHandle::complete(read, error, result)
    })
}

/// Writes all of `data` into the tunnel and flushes it.
///
/// # Safety
///
/// `runtime` and `tunnel` must be handles that have not been freed, and
/// `data` must point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_tunnel_write(
    runtime: Option<&Runtime>,
    tunnel: Option<&Tunnel>,
    data: *const u8,
    data_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets.
        let (Some(runtime), Some(tunnel), Some(data)) = (runtime, tunnel, unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(async {
            use tokio::io::AsyncWriteExt;
            let mut writer = tunnel.writer.lock().await;
            writer.write_all(data).await?;
            writer.flush().await
        });
        ErrorHandle::conclude(error, result.map_err(crate::errors::Error::from))
    })
}

/// Says this end has finished sending; what the far end sends can still be
/// read.
///
/// # Safety
///
/// `runtime` and `tunnel` must be handles that have not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_tunnel_shutdown(
    runtime: Option<&Runtime>,
    tunnel: Option<&Tunnel>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(tunnel)) = (runtime, tunnel) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(async {
            use tokio::io::AsyncWriteExt;
            tunnel.writer.lock().await.shutdown().await
        });
        ErrorHandle::conclude(error, result.map_err(crate::errors::Error::from))
    })
}

/// Releases a [`Tunnel`], closing it.
///
/// # Safety
///
/// `tunnel` must come from [`soyokaze_connection_tunnel`] and not have been
/// freed, with no call running on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_tunnel_free(tunnel: *mut Tunnel) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `tunnel` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { Owned::free(tunnel) }
    })
}

/// The connection identifier a client would give a connection to `host` on
/// `target`, owned by the caller.
///
/// The same identifier every message on that connection carries, so a caller
/// can key its own bookkeeping on what the library will use.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed, `host`
/// must point to `host_len` readable octets, and `target` must point to a
/// readable [`Port`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_id(client: Option<&Client>, host: *const u8, host_len: usize, target: Option<&Port>) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, and that the path `target` holds is null or points to
        // `path_len` readable octets.
        let (Some(client), Some(host), Some(target)) =
            (client, unsafe { Slice::borrow_text(host, host_len) }, target.and_then(|target| unsafe { target.parse() }))
        else {
            return Buffer::EMPTY;
        };

        Buffer::new(client.id(host, &target).0.to_vec())
    })
}

/// The authority a client would send for `host` on `target`, owned by the
/// caller.
///
/// The port is left off when it is the scheme's default, which is what an
/// origin expects to see in `Host` or `:authority`.
///
/// # Safety
///
/// As [`soyokaze_client_id`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_authority(client: Option<&Client>, host: *const u8, host_len: usize, target: Option<&Port>) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, and that the path `target` holds is null or points to
        // `path_len` readable octets.
        let (Some(client), Some(host), Some(target)) =
            (client, unsafe { Slice::borrow_text(host, host_len) }, target.and_then(|target| unsafe { target.parse() }))
        else {
            return Buffer::EMPTY;
        };

        Buffer::new(client.authority(host, &target).into_bytes())
    })
}

/// The ECH configuration list a client would use for `host`, borrowed from the
/// client.
///
/// Absent when the client has none for that host, either exactly or through
/// the `*` fallback.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed, and
/// `host` must point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_ech(client: Option<&Client>, host: *const u8, host_len: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        let (Some(client), Some(host)) = (client, unsafe { Slice::borrow_text(host, host_len) }) else {
            return Slice::ABSENT;
        };

        match client.ech(host) {
            Some(config) => Slice::new(config),
            None => Slice::ABSENT,
        }
    })
}

/// The version a client would use without negotiating one.
///
/// A plain connection has no ALPN to settle a version with, so the client must
/// have been given exactly one version to offer. Fails when it was given
/// several, since nothing could then choose between them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_prior_version(
    client: Option<&Client>,
    out: Option<&mut MaybeUninit<Version>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(client) = client else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match client.prior_version() {
            Ok(version) => {
                if let Some(out) = out {
                    out.write(version);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Whether every version the client offers runs over QUIC.
///
/// A client like that dials UDP and nothing else, which is what decides how a
/// URL with no port is reached.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_only_quic(client: Option<&Client>) -> bool {
    crate::ffi::Guard::run(move || client.is_some_and(|client| client.only_quic()))
}

/// How many versions the client offers.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_version_count(client: Option<&Client>) -> usize {
    crate::ffi::Guard::run(move || client.map_or(0, |client| client.config.versions.len()))
}

/// The version at `index` among those the client offers, or `-1` past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_version_at(client: Option<&Client>, index: usize) -> i32 {
    crate::ffi::Guard::run(move || match client.and_then(|client| client.config.versions.get(index)) {
        Some(&version) => version as i32,
        None => -1,
    })
}

/// The client's cookie jar, as a handle of its own, or null when it keeps
/// none.
///
/// Borrowed from the client and valid until it is freed; it must not be freed
/// with `soyokaze_cookiejar_free`, which would take the client's jar with it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_jar(client: Option<&Client>) -> *const crate::cookies::CookieJar {
    crate::ffi::Guard::run(move || match client.and_then(|client| client.jar.as_ref()) {
        Some(jar) => std::sync::Arc::as_ptr(jar),
        None => std::ptr::null(),
    })
}

/// The client's HSTS store, as a handle of its own, or null when it keeps
/// none.
///
/// As [`soyokaze_client_jar`], for the store.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_store(client: Option<&Client>) -> *const crate::hsts::HSTSStore {
    crate::ffi::Guard::run(move || match client.and_then(|client| client.store.as_ref()) {
        Some(store) => std::sync::Arc::as_ptr(store),
        None => std::ptr::null(),
    })
}

/// Rewrites a URL to `https` when the client's HSTS store insists on it.
///
/// Does nothing when the client keeps no store, or when the host has no policy
/// on file. Returns whether the URL was rewritten.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_apply_hsts(client: Option<&Client>, url: Option<&mut URL>) -> bool {
    crate::ffi::Guard::run(move || {
        let (Some(client), Some(url)) = (client, url) else {
            return false;
        };

        let before = url.scheme.clone();
        client.apply_hsts(url, std::time::Instant::now());
        before != url.scheme
    })
}

/// Builds the request finalizer a client would use for `authority`.
///
/// Freed with `soyokaze_request_finalizer_free`.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed, and
/// `authority` must point to `authority_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_request_finalizer(
    client: Option<&Client>,
    authority: *const u8,
    authority_len: usize,
) -> *mut crate::finalizer::RequestFinalizer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `authority` is null or points to
        // `authority_len` readable octets, which outlive this call.
        let (Some(client), Some(authority)) = (client, unsafe { Slice::borrow_text(authority, authority_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(client.request_finalizer(authority)))
    })
}
