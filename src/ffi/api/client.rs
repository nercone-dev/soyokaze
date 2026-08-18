//! Dialling an origin and issuing requests, from C.
//!
//! [`soyokaze_client_fetch`] and its shorthands each dial, exchange one
//! message, and close. [`soyokaze_client_open`] hands back the connection
//! instead, so several messages may go over one.

use crate::api::client::Client;
use crate::ffi::models::Limits;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::models::Port;
use crate::ffi::tls::{ECHEntry, TLSConfig};
use crate::ffi::websocket::WebSocket;
use crate::ffi::{Buffer, Interrupt, Runtime, Slice};
use crate::models::{Message, Method, Role, URL, Version};
use crate::protocol::base::{AnyConnection, Connection};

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
    /// The connection itself.
    pub connection: AnyConnection,
    /// What makes a call waiting on it give up.
    pub interrupt: Interrupt,
}

impl ConnectionHandle {
    /// A handle for `connection`, owned by the caller.
    pub fn into_raw(connection: AnyConnection) -> *mut ConnectionHandle {
        Box::into_raw(Box::new(ConnectionHandle { connection, interrupt: Interrupt::new() }))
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

        Some(unsafe { &(*handle).connection })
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

        Some(unsafe { (&mut (*handle).connection, &(*handle).interrupt) })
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

        Some(unsafe { &(*handle).interrupt })
    }
}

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
    /// handshake included. Zero waits forever.
    pub connection_timeout: f64,
}

impl ClientLimits {
    /// The [`ClientLimits`] this stands for.
    ///
    /// [`ClientLimits`]: crate::api::client::ClientLimits
    pub fn parse(&self) -> crate::api::client::ClientLimits {
        crate::api::client::ClientLimits { message: self.message.parse(), connection_timeout: self.connection_timeout }
    }

    /// The C half of `limits`, field for field.
    pub fn build(limits: &crate::api::client::ClientLimits) -> Self {
        Self { message: Limits::build(&limits.message), connection_timeout: limits.connection_timeout }
    }
}

/// The default [`ClientLimits`], to be adjusted and passed back.
///
/// [`ClientLimits`]: crate::api::client::ClientLimits
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_limits_default() -> ClientLimits {
    ClientLimits::build(&crate::api::client::ClientLimits::default())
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
    /// In seconds, how long one request may take as a whole. Zero or below
    /// waits forever, which is the default.
    pub request_timeout: f64,
    /// In seconds, how long a dial waits on one address before also trying
    /// the next (RFC 8305). Zero or below takes the default, 0.25.
    pub connection_attempt_delay: f64,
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
        request_timeout: 0.0,
        connection_attempt_delay: crate::api::client::ClientConfig::CONNECTION_ATTEMPT_DELAY,
    };

    /// The [`Client`] this configures.
    ///
    /// `None` when an entry is unusable: a number that names no version, a
    /// null root, a TLS list that is not UTF-8, or an ECH host that is null
    /// or not UTF-8.
    ///
    /// # Safety
    ///
    /// Every pointer in the struct must either be null or point to its stated
    /// number of readable elements, themselves valid.
    pub unsafe fn build(&self) -> Option<Client> {
        let mut config = crate::api::client::ClientConfig {
            secure: self.secure,
            cookies: self.cookies,
            hsts: self.hsts,
            request_timeout: self.request_timeout,
            ..crate::api::client::ClientConfig::default()
        };

        if self.max_informational_responses != 0 {
            config.max_informational_responses = self.max_informational_responses;
        }

        if crate::helpers::sync::Timeout::armed(self.connection_attempt_delay) {
            config.connection_attempt_delay = self.connection_attempt_delay;
        }

        let versions = unsafe { Version::parse_all(self.versions, self.version_count) }?;
        if !versions.is_empty() {
            config.versions = versions;
        }

        if let Some(limits) = unsafe { self.limits.as_ref() } {
            config.limits = limits.parse();
        }

        if !self.roots.is_null() {
            let mut roots = Vec::with_capacity(self.root_count);
            for index in 0..self.root_count {
                let slice = unsafe { *self.roots.add(index) };
                roots.push(unsafe { Slice::borrow(slice.data, slice.len) }?.to_vec());
            }
            config.roots = Some(roots);
        }

        if let Some(tls) = unsafe { self.tls.as_ref() } {
            config.tls = unsafe { tls.parse() }?;
        }

        if !self.ech.is_null() {
            for index in 0..self.ech_count {
                let entry = unsafe { *self.ech.add(index) };
                let host = unsafe { Slice::borrow_text(entry.host.data, entry.host.len) }?;
                let list = unsafe { Slice::borrow(entry.config_list.data, entry.config_list.len) }?;
                config.ech.insert(host.to_owned(), list.to_vec());
            }
        }

        Some(Client::new(config))
    }
}

/// The configuration a null pointer stands for, to be adjusted and passed to
/// [`soyokaze_client_new`].
///
/// Starting from this rather than from a zeroed struct is what keeps a caller
/// working when fields are added.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_client_config_default() -> ClientConfig {
    ClientConfig::DEFAULT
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
pub unsafe extern "C" fn soyokaze_client_new(config: *const ClientConfig) -> *mut Client {
    let config = unsafe { config.as_ref() }.copied().unwrap_or(ClientConfig::DEFAULT);

    match unsafe { config.build() } {
        Some(client) => Box::into_raw(Box::new(client)),
        None => std::ptr::null_mut(),
    }
}

/// Releases a [`Client`].
///
/// # Safety
///
/// `client` must come from [`soyokaze_client_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_free(client: *mut Client) {
    if !client.is_null() {
        drop(unsafe { Box::from_raw(client) });
    }
}

/// Makes one request and hands back the response.
///
/// Dials, exchanges, and closes. HSTS is applied to the URL first; `Host` and
/// `Cookie` are filled in unless `request` already carries them; and any
/// `Set-Cookie` and `Strict-Transport-Security` on the response are taken into
/// the client's state. Redirects are not followed.
///
/// `request` may be null. When it is not, its field section and body are used
/// for the request and the handle is consumed — the caller must not free it.
///
/// # Safety
///
/// `runtime` and `client` must be handles that have not been freed, `url` must
/// point to `url_len` readable octets, `request` must either be null or be a
/// message handle the caller owns, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_fetch(runtime: *mut Runtime, client: *const Client, method: i32, url: *const u8, url_len: usize, request: *mut Message, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    let request = (!request.is_null()).then(|| *unsafe { Box::from_raw(request) });

    let Some(method) = Method::from_code(method) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    let (Some(runtime), Some(client), Some(url)) = (unsafe { runtime.as_ref() }, unsafe { client.as_ref() }, unsafe { Slice::borrow_text(url, url_len) })
    else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    let (headers, body) = match request {
        Some(request) => (request.headers, request.body),
        None => (None, None),
    };

    match runtime.0.block_on(client.fetch(method, url, headers, body)) {
        Ok(response) => {
            unsafe { *out = Box::into_raw(Box::new(response)) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
}

/// A `GET`; see [`soyokaze_client_fetch`].
///
/// # Safety
///
/// As [`soyokaze_client_fetch`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_get(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    unsafe { soyokaze_client_fetch(runtime, client, Method::GET as i32, url, url_len, std::ptr::null_mut(), out, error) }
}

/// A `HEAD`; see [`soyokaze_client_fetch`].
///
/// # Safety
///
/// As [`soyokaze_client_fetch`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_head(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    unsafe { soyokaze_client_fetch(runtime, client, Method::HEAD as i32, url, url_len, std::ptr::null_mut(), out, error) }
}

/// A `POST`; see [`soyokaze_client_fetch`].
///
/// # Safety
///
/// As [`soyokaze_client_fetch`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_post(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, request: *mut Message, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    unsafe { soyokaze_client_fetch(runtime, client, Method::POST as i32, url, url_len, request, out, error) }
}

/// A `PUT`; see [`soyokaze_client_fetch`].
///
/// # Safety
///
/// As [`soyokaze_client_fetch`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_put(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, request: *mut Message, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    unsafe { soyokaze_client_fetch(runtime, client, Method::PUT as i32, url, url_len, request, out, error) }
}

/// A `DELETE`; see [`soyokaze_client_fetch`].
///
/// # Safety
///
/// As [`soyokaze_client_fetch`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_delete(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    unsafe { soyokaze_client_fetch(runtime, client, Method::DELETE as i32, url, url_len, std::ptr::null_mut(), out, error) }
}

/// Opens a connection for a URL, taking the transport from its scheme.
///
/// # Safety
///
/// `runtime`, `client` and `url` must be handles that have not been freed, and
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_open(runtime: *mut Runtime, client: *const Client, url: *const URL, out: *mut *mut ConnectionHandle, error: *mut *mut ErrorHandle) -> Status {
    let (Some(runtime), Some(client), Some(url)) = (unsafe { runtime.as_ref() }, unsafe { client.as_ref() }, unsafe { url.as_ref() })
    else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    match runtime.0.block_on(client.open(url)) {
        Ok(connection) => {
            unsafe { *out = ConnectionHandle::into_raw(connection) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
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
pub unsafe extern "C" fn soyokaze_client_connect(runtime: *mut Runtime, client: *const Client, host: *const u8, host_len: usize, port: *const Port, out: *mut *mut ConnectionHandle, error: *mut *mut ErrorHandle) -> Status {
    let (Some(runtime), Some(client), Some(host), Some(port)) = (
        unsafe { runtime.as_ref() },
        unsafe { client.as_ref() },
        unsafe { Slice::borrow_text(host, host_len) },
        unsafe { port.as_ref() },
    ) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    let Some(port) = (unsafe { port.parse() }) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    match runtime.0.block_on(client.connect(host, port)) {
        Ok(connection) => {
            unsafe { *out = ConnectionHandle::into_raw(connection) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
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
pub unsafe extern "C" fn soyokaze_client_request(runtime: *mut Runtime, client: *const Client, connection: *mut ConnectionHandle, request: *mut Message, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    if request.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    let request = *unsafe { Box::from_raw(request) };

    let (Some(runtime), Some(client), Some((connection, interrupt))) = (unsafe { runtime.as_ref() }, unsafe { client.as_ref() }, unsafe { ConnectionHandle::parts(connection) })
    else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    match runtime.0.block_on(interrupt.guard(client.request(connection, request))) {
        Ok(response) => {
            unsafe { *out = Box::into_raw(Box::new(response)) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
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
pub unsafe extern "C" fn soyokaze_client_websocket(runtime: *mut Runtime, client: *const Client, url: *const u8, url_len: usize, out: *mut *mut WebSocket, error: *mut *mut ErrorHandle) -> Status {
    let (Some(runtime), Some(client), Some(url)) = (unsafe { runtime.as_ref() }, unsafe { client.as_ref() }, unsafe { Slice::borrow_text(url, url_len) })
    else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    match runtime.0.block_on(client.websocket(url)) {
        Ok(connection) => {
            unsafe { *out = WebSocket::into_raw(connection, runtime.0.handle().clone()) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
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
    unsafe { ConnectionHandle::connection(connection) }.map_or(Version::V1_1, |connection| connection.version())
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
pub unsafe extern "C" fn soyokaze_connection_role(connection: *const ConnectionHandle) -> u32 {
    match unsafe { ConnectionHandle::connection(connection) } {
        Some(connection) => Role::build(connection.role()),
        None => Role::build(Role::UserAgent),
    }
}

/// The connection's identifier, owned by the caller.
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_id(connection: *const ConnectionHandle) -> Buffer {
    match unsafe { ConnectionHandle::connection(connection) } {
        Some(connection) => Buffer::new(connection.id().0.to_vec()),
        None => Buffer::EMPTY,
    }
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
    match unsafe { ConnectionHandle::connection(connection) }.and_then(Connection::client) {
        Some(client) => Buffer::new(client.to_string().into_bytes()),
        None => Buffer::EMPTY,
    }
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
pub unsafe extern "C" fn soyokaze_connection_send(runtime: *mut Runtime, connection: *mut ConnectionHandle, message: *mut Message, error: *mut *mut ErrorHandle) -> Status {
    if message.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    let message = *unsafe { Box::from_raw(message) };

    let (Some(runtime), Some((connection, interrupt))) = (unsafe { runtime.as_ref() }, unsafe { ConnectionHandle::parts(connection) }) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    match runtime.0.block_on(interrupt.guard(connection.send(message))) {
        Ok(()) => Status::Ok,
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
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
pub unsafe extern "C" fn soyokaze_connection_receive(runtime: *mut Runtime, connection: *mut ConnectionHandle, out: *mut *mut Message, error: *mut *mut ErrorHandle) -> Status {
    let (Some(runtime), Some((connection, interrupt))) = (unsafe { runtime.as_ref() }, unsafe { ConnectionHandle::parts(connection) }) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    match runtime.0.block_on(interrupt.guard(connection.receive())) {
        Ok(message) => {
            unsafe { *out = Box::into_raw(Box::new(message)) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
}

/// Opens a WebSocket over an already-open connection and takes it over.
///
/// The client-side counterpart of a server accepting one. The connection is
/// consumed whether the handshake succeeds or not — the caller must not free
/// or use it again. The socket carries its runtime with it, but `runtime`
/// must outlive the socket.
///
/// # Safety
///
/// `runtime` must be a handle that has not been freed, `connection` must be
/// one the caller owns, `authority` and `target` must point to their stated
/// number of readable octets, `limits` must be null or readable, and `out`
/// must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_open_websocket(runtime: *mut Runtime, connection: *mut ConnectionHandle, authority: *const u8, authority_len: usize, target: *const u8, target_len: usize, limits: *const crate::ffi::models::Limits, out: *mut *mut WebSocket, error: *mut *mut ErrorHandle) -> Status {
    if connection.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    let ConnectionHandle { connection, interrupt } = *unsafe { Box::from_raw(connection) };

    let (Some(runtime), Some(authority), Some(target)) = (
        unsafe { runtime.as_ref() },
        unsafe { Slice::borrow_text(authority, authority_len) },
        unsafe { Slice::borrow_text(target, target_len) },
    ) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    if out.is_null() {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    }

    let limits = unsafe { crate::ffi::models::Limits::or_default(limits) };

    match runtime.0.block_on(interrupt.guard(connection.open_websocket(authority, target, limits))) {
        Ok(socket) => {
            unsafe { *out = WebSocket::into_raw(socket, runtime.0.handle().clone()) };
            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
}

/// Whether another message may go over the connection.
///
/// # Safety
///
/// As [`soyokaze_connection_version`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_reusable(connection: *const ConnectionHandle) -> bool {
    unsafe { ConnectionHandle::connection(connection) }.is_some_and(|connection| connection.reusable())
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
pub unsafe extern "C" fn soyokaze_connection_close(runtime: *mut Runtime, connection: *mut ConnectionHandle) {
    if let (Some(runtime), Some((connection, _))) = (unsafe { runtime.as_ref() }, unsafe { ConnectionHandle::parts(connection) }) {
        runtime.0.block_on(connection.close());
    }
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
    if let Some(interrupt) = unsafe { ConnectionHandle::interrupt(connection) } {
        interrupt.raise();
    }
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
    if !connection.is_null() {
        drop(unsafe { Box::from_raw(connection) });
    }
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
pub unsafe extern "C" fn soyokaze_client_id(client: *const Client, host: *const u8, host_len: usize, target: *const Port) -> Buffer {
    let (Some(client), Some(host), Some(target)) = (unsafe { client.as_ref() }, unsafe { Slice::borrow_text(host, host_len) }, unsafe { target.as_ref() }.and_then(|target| unsafe { target.parse() })) else {
        return Buffer::EMPTY;
    };

    Buffer::new(client.id(host, &target).0.to_vec())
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
pub unsafe extern "C" fn soyokaze_client_authority(client: *const Client, host: *const u8, host_len: usize, target: *const Port) -> Buffer {
    let (Some(client), Some(host), Some(target)) = (unsafe { client.as_ref() }, unsafe { Slice::borrow_text(host, host_len) }, unsafe { target.as_ref() }.and_then(|target| unsafe { target.parse() })) else {
        return Buffer::EMPTY;
    };

    Buffer::new(client.authority(host, &target).into_bytes())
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
pub unsafe extern "C" fn soyokaze_client_ech(client: *const Client, host: *const u8, host_len: usize) -> Slice {
    let (Some(client), Some(host)) = (unsafe { client.as_ref() }, unsafe { Slice::borrow_text(host, host_len) }) else {
        return Slice::ABSENT;
    };

    match client.ech(host) {
        Some(config) => Slice::new(config),
        None => Slice::ABSENT,
    }
}

/// The version a client would use without negotiating one.
///
/// A plain connection has no ALPN to settle a version with, so the client must
/// have been given exactly one version to offer. Fails when it was given
/// several, since nothing could then choose between them.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_prior_version(client: *const Client, out: *mut Version, error: *mut *mut ErrorHandle) -> Status {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return unsafe { ErrorHandle::raise(error, Status::Invalid) };
    };

    match client.prior_version() {
        Ok(version) => {
            if !out.is_null() {
                unsafe { *out = version };
            }

            Status::Ok
        }
        Err(failure) => unsafe { ErrorHandle::report(error, &failure) },
    }
}

/// Whether every version the client offers runs over QUIC.
///
/// A client like that dials UDP and nothing else, which is what decides how a
/// URL with no port is reached.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_only_quic(client: *const Client) -> bool {
    unsafe { client.as_ref() }.is_some_and(|client| client.only_quic())
}

/// How many versions the client offers.
///
/// # Safety
///
/// As [`soyokaze_client_only_quic`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_version_count(client: *const Client) -> usize {
    unsafe { client.as_ref() }.map_or(0, |client| client.config.versions.len())
}

/// The version at `index` among those the client offers, or `-1` past the end.
///
/// # Safety
///
/// As [`soyokaze_client_only_quic`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_version_at(client: *const Client, index: usize) -> i32 {
    match unsafe { client.as_ref() }.and_then(|client| client.config.versions.get(index)) {
        Some(&version) => version as i32,
        None => -1,
    }
}

/// The client's cookie jar, as a handle of its own, or null when it keeps
/// none.
///
/// Borrowed from the client and valid until it is freed; it must not be freed
/// with `soyokaze_cookiejar_free`, which would take the client's jar with it.
///
/// # Safety
///
/// As [`soyokaze_client_only_quic`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_jar(client: *const Client) -> *const crate::cookies::CookieJar {
    match unsafe { client.as_ref() }.and_then(|client| client.jar.as_ref()) {
        Some(jar) => std::sync::Arc::as_ptr(jar),
        None => std::ptr::null(),
    }
}

/// The client's HSTS store, as a handle of its own, or null when it keeps
/// none.
///
/// As [`soyokaze_client_jar`], for the store.
///
/// # Safety
///
/// As [`soyokaze_client_only_quic`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_store(client: *const Client) -> *const crate::hsts::HSTSStore {
    match unsafe { client.as_ref() }.and_then(|client| client.store.as_ref()) {
        Some(store) => std::sync::Arc::as_ptr(store),
        None => std::ptr::null(),
    }
}

/// Rewrites a URL to `https` when the client's HSTS store insists on it.
///
/// Does nothing when the client keeps no store, or when the host has no policy
/// on file. Returns whether the URL was rewritten.
///
/// # Safety
///
/// `client` must either be null or be a handle that has not been freed, and
/// `url` must be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_client_apply_hsts(client: *const Client, url: *mut URL) -> bool {
    let (Some(client), Some(url)) = (unsafe { client.as_ref() }, unsafe { url.as_mut() }) else {
        return false;
    };

    let before = url.scheme.clone();
    client.apply_hsts(url, std::time::Instant::now());
    before != url.scheme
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
pub unsafe extern "C" fn soyokaze_client_request_finalizer(client: *const Client, authority: *const u8, authority_len: usize) -> *mut crate::finalizer::RequestFinalizer {
    let (Some(client), Some(authority)) = (unsafe { client.as_ref() }, unsafe { Slice::borrow_text(authority, authority_len) }) else {
        return std::ptr::null_mut();
    };

    Box::into_raw(Box::new(client.request_finalizer(authority)))
}
