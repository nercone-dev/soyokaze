//! Proxies on the client side, from C.
//!
//! The same pieces as [`crate::proxy`]: a [`Proxy`] read from a URL, its
//! [`ProxyCredentials`], the [`NoProxy`] list of hosts that go direct, the
//! [`ProxyEnvironment`] that picks a proxy for a target, and the
//! [`ProxyTarget`] a tunnel leads to. [`ProxyScheme`] crosses as its number
//! (`soyokaze_proxy_scheme_t`), converted with [`ProxyScheme::from_code`].
//!
//! [`ProxyTunnel`](crate::proxy::ProxyTunnel), the handshake run over a
//! transport already connected to the proxy, is not bound: its transport is
//! any `AsyncRead + AsyncWrite` value, which no handle here stands for, and
//! a client built through this ABI dials its proxy itself.

use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::net::IpAddr;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::proxy::{NoProxy, Proxy, ProxyCredentials, ProxyEnvironment, ProxyScheme, ProxyTarget};

impl ProxyScheme {
    /// The scheme a wire code names, or `None` when it names none.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::HTTP,
            1 => Self::HTTPS,
            2 => Self::SOCKS5,
            3 => Self::SOCKS5H,
            _ => return None,
        })
    }

    /// The wire code of the scheme, which [`ProxyScheme::from_code`] reads
    /// back.
    pub fn code(self) -> i32 {
        match self {
            Self::HTTP => 0,
            Self::HTTPS => 1,
            Self::SOCKS5 => 2,
            Self::SOCKS5H => 3,
        }
    }
}

/// The scheme named `name`, compared case-insensitively, or `-1` for any
/// other.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_scheme_from_name(name: *const u8, name_len: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(name, name_len) }.and_then(ProxyScheme::from_name) {
            Some(scheme) => scheme.code(),
            None => -1,
        }
    })
}

/// The scheme's name in a URL, borrowed from the library; absent for a
/// number that names none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_scheme_name(scheme: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(ProxyScheme::from_code(scheme).map(ProxyScheme::name))
    })
}

/// The port a proxy URL of this scheme defaults to; zero for a number that
/// names no scheme.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_scheme_default_port(scheme: i32) -> u16 {
    crate::ffi::Guard::run(move || {
        ProxyScheme::from_code(scheme).map_or(0, ProxyScheme::default_port)
    })
}

/// Whether the proxy resolves the target's name; false for a number that
/// names no scheme.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_scheme_resolves_remotely(scheme: i32) -> bool {
    crate::ffi::Guard::run(move || {
        ProxyScheme::from_code(scheme).is_some_and(ProxyScheme::resolves_remotely)
    })
}

/// Builds [`ProxyCredentials`] of `username` and `password`, taken as they
/// are (not percent-decoded).
///
/// Returns null when an argument is null or not UTF-8.
///
/// # Safety
///
/// `username` and `password` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_credentials_new(username: *const u8, username_len: usize, password: *const u8, password_len: usize) -> *mut ProxyCredentials {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `username` is null or points to
        // `username_len` readable octets; `password` is null or points to
        // `password_len` readable octets; all of which outlive this call.
        let (Some(username), Some(password)) = (unsafe { Slice::borrow_text(username, username_len) }, unsafe { Slice::borrow_text(password, password_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(ProxyCredentials { username: username.to_owned(), password: password.to_owned() }))
    })
}

/// Reads the userinfo of a URL (`user[:password]`), percent-decoding each
/// part ([`ProxyCredentials::from_userinfo`]).
///
/// # Safety
///
/// `userinfo` must either be null or point to `userinfo_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_credentials_from_userinfo(userinfo: *const u8, userinfo_len: usize, out: Option<&mut MaybeUninit<*mut ProxyCredentials>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `userinfo` is null or points to
        // `userinfo_len` readable octets, which outlive this call.
        let Some(userinfo) = (unsafe { Slice::borrow_text(userinfo, userinfo_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, ProxyCredentials::from_userinfo(userinfo).map(|credentials| Box::into_raw(Box::new(credentials))))
    })
}

/// Releases [`ProxyCredentials`].
///
/// # Safety
///
/// `credentials` must come from [`soyokaze_proxy_credentials_new`] or
/// [`soyokaze_proxy_credentials_from_userinfo`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_credentials_free(credentials: *mut ProxyCredentials) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `credentials` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(credentials) }
    })
}

/// The user name, borrowed from `credentials`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_credentials_username(credentials: Option<&ProxyCredentials>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(credentials.map(|credentials| credentials.username.as_str()))
    })
}

/// The password, borrowed from `credentials`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_credentials_password(credentials: Option<&ProxyCredentials>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(credentials.map(|credentials| credentials.password.as_str()))
    })
}

/// The `Proxy-Authorization` value for the Basic scheme, owned by the
/// caller ([`ProxyCredentials::basic`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_credentials_basic(credentials: Option<&ProxyCredentials>, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(credentials), Some(out)) = (credentials, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, credentials.basic().map(|value| Buffer::new(value.into_bytes())))
    })
}

/// Reads a proxy URL ([`Proxy::parse`]), handing back a [`Proxy`] the caller
/// frees with [`soyokaze_proxy_free`].
///
/// # Safety
///
/// `url` must either be null or point to `url_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_parse(url: *const u8, url_len: usize, out: Option<&mut MaybeUninit<*mut Proxy>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `url` is null or points to `url_len`
        // readable octets, which outlive this call.
        let Some(url) = (unsafe { Slice::borrow_text(url, url_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, Proxy::parse(url).map(|proxy| Box::into_raw(Box::new(proxy))))
    })
}

/// Builds a [`Proxy`] from its parts, as a struct literal does: nothing is
/// checked. `credentials` is copied, and a null one means none.
///
/// Returns null for a number that names no scheme, or a `host` that is null
/// or not UTF-8.
///
/// # Safety
///
/// `host` must either be null or point to `host_len` readable octets, and
/// `credentials` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_new(scheme: i32, host: *const u8, host_len: usize, port: u16, credentials: Option<&ProxyCredentials>) -> *mut Proxy {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        let (Some(scheme), Some(host)) = (ProxyScheme::from_code(scheme), unsafe { Slice::borrow_text(host, host_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(Proxy { scheme, host: host.to_owned(), port, credentials: credentials.cloned() }))
    })
}

/// Releases a [`Proxy`].
///
/// # Safety
///
/// `proxy` must come from [`soyokaze_proxy_parse`] or [`soyokaze_proxy_new`]
/// and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_free(proxy: *mut Proxy) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `proxy` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(proxy) }
    })
}

/// How to talk to the proxy, or `-1` for a null `proxy`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_scheme(proxy: Option<&Proxy>) -> i32 {
    crate::ffi::Guard::run(move || {
        proxy.map_or(-1, |proxy| proxy.scheme.code())
    })
}

/// The proxy's host, an IPv6 address without brackets, borrowed from
/// `proxy`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_host(proxy: Option<&Proxy>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(proxy.map(|proxy| proxy.host.as_str()))
    })
}

/// The proxy's port.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_port(proxy: Option<&Proxy>) -> u16 {
    crate::ffi::Guard::run(move || {
        proxy.map_or(0, |proxy| proxy.port)
    })
}

/// What to log in with, borrowed from `proxy` and valid until it is freed,
/// or null when it has nothing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_credentials(proxy: Option<&Proxy>) -> *const ProxyCredentials {
    crate::ffi::Guard::run(move || {
        match proxy.and_then(|proxy| proxy.credentials.as_ref()) {
            Some(credentials) => credentials,
            None => std::ptr::null(),
        }
    })
}

/// The `Proxy-Authorization` value for the proxy's credentials, owned by
/// the caller ([`Proxy::authorization`]); empty with a null pointer when
/// there is none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_authorization(proxy: Option<&Proxy>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match proxy.and_then(Proxy::authorization) {
            Some(value) => Buffer::new(value.into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// The longest target host name accepted, in octets.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_target_max_name() -> usize {
    crate::ffi::Guard::run(move || {
        ProxyTarget::MAX_NAME
    })
}

/// Reads a target host ([`ProxyTarget::parse`]), handing back a
/// [`ProxyTarget`] the caller frees with [`soyokaze_proxy_target_free`].
///
/// # Safety
///
/// `host` must either be null or point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_target_parse(host: *const u8, host_len: usize, out: Option<&mut MaybeUninit<*mut ProxyTarget>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        let Some(host) = (unsafe { Slice::borrow_text(host, host_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, ProxyTarget::parse(host).map(|target| Box::into_raw(Box::new(target))))
    })
}

/// Releases a [`ProxyTarget`].
///
/// # Safety
///
/// `target` must come from [`soyokaze_proxy_target_parse`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_target_free(target: *mut ProxyTarget) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `target` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(target) }
    })
}

/// Whether the target is an IP address rather than a host name.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_target_is_ip(target: Option<&ProxyTarget>) -> bool {
    crate::ffi::Guard::run(move || {
        matches!(target, Some(ProxyTarget::IP(_)))
    })
}

/// The target's host, owned by the caller: the name, or the address in its
/// usual text form, an IPv6 one without brackets.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_target_host(target: Option<&ProxyTarget>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match target {
            Some(ProxyTarget::IP(IpAddr::V4(address))) => Buffer::new(address.to_string().into_bytes()),
            Some(ProxyTarget::IP(IpAddr::V6(address))) => Buffer::new(address.to_string().into_bytes()),
            Some(ProxyTarget::Name(name)) => Buffer::new(name.clone().into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// The authority-form `host:port` a `CONNECT` names, owned by the caller
/// ([`ProxyTarget::authority`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_target_authority(target: Option<&ProxyTarget>, port: u16) -> Buffer {
    crate::ffi::Guard::run(move || {
        match target {
            Some(target) => Buffer::new(target.authority(port).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// Whether `host` is a non-empty run of the characters a DNS host name is
/// written in ([`ProxyTarget::is_name`]).
///
/// # Safety
///
/// `host` must either be null or point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_target_is_name(host: *const u8, host_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        unsafe { Slice::borrow_text(host, host_len) }.is_some_and(ProxyTarget::is_name)
    })
}

/// Reads a decimal port from 1 to 65535 through `out`, returning whether it
/// is one ([`ProxyTarget::parse_port`]).
///
/// # Safety
///
/// `port` must either be null or point to `port_len` readable octets, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_target_parse_port(port: *const u8, port_len: usize, out: Option<&mut MaybeUninit<u16>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `port` is null or points to `port_len`
        // readable octets, which outlive this call.
        let Some(number) = (unsafe { Slice::borrow_text(port, port_len) }).and_then(ProxyTarget::parse_port) else {
            return false;
        };

        if let Some(out) = out {
            out.write(number);
        }

        true
    })
}

/// The most entries a [`NoProxy`] list keeps.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_no_proxy_max_entries() -> usize {
    crate::ffi::Guard::run(move || {
        NoProxy::MAX_ENTRIES
    })
}

/// Reads a comma-separated `no_proxy` list ([`NoProxy::parse`]): entries
/// that are empty or malformed are skipped, so reading never fails.
///
/// Returns null only when `list` is null or not UTF-8.
///
/// # Safety
///
/// `list` must either be null or point to `list_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_no_proxy_parse(list: *const u8, list_len: usize) -> *mut NoProxy {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `list` is null or points to `list_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(list, list_len) } {
            Some(list) => Box::into_raw(Box::new(NoProxy::parse(list))),
            None => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`NoProxy`] list.
///
/// # Safety
///
/// `list` must come from [`soyokaze_no_proxy_parse`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_no_proxy_free(list: *mut NoProxy) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `list` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(list) }
    })
}

/// How many entries the list kept.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_no_proxy_count(list: Option<&NoProxy>) -> usize {
    crate::ffi::Guard::run(move || {
        list.map_or(0, |list| list.entries().len())
    })
}

/// Whether `host` on `port` bypasses the proxy ([`NoProxy::matches`]).
///
/// # Safety
///
/// `list` must either be null or be a handle that has not been freed, and
/// `host` must either be null or point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_no_proxy_matches(list: Option<&NoProxy>, host: *const u8, host_len: usize, port: u16) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        let (Some(list), Some(host)) = (list, unsafe { Slice::borrow_text(host, host_len) }) else {
            return false;
        };

        list.matches(host, port)
    })
}

impl ProxyEnvironment {
    /// The variables a setting is read from, by the wire code
    /// [`soyokaze_proxy_environment_variable`] names settings with: `0`
    /// http, `1` https, `2` all, `3` no_proxy.
    pub fn variables(setting: i32) -> Option<&'static [&'static str]> {
        Some(match setting {
            0 => Self::HTTP,
            1 => Self::HTTPS,
            2 => Self::ALL,
            3 => Self::NO_PROXY,
            _ => return None,
        })
    }
}

/// The name of the `index`-th variable a setting is read from, in the order
/// they are tried, borrowed from the library; absent past the end, and for
/// a setting other than `0` http, `1` https, `2` all and `3` no_proxy.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_variable(setting: i32, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(ProxyEnvironment::variables(setting).and_then(|names| names.get(index).copied()))
    })
}

/// Reads the process environment ([`ProxyEnvironment::read`]), handing back
/// a [`ProxyEnvironment`] the caller frees with
/// [`soyokaze_proxy_environment_free`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_read(out: Option<&mut MaybeUninit<*mut ProxyEnvironment>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, ProxyEnvironment::read().map(|environment| Box::into_raw(Box::new(environment))))
    })
}

/// What [`soyokaze_proxy_environment_from_lookup`] asks a variable's value
/// of: called with `context` and the variable's name, it writes the value
/// through `value` and returns true, or returns false when the variable is
/// unset. The value must stay readable until the
/// `soyokaze_proxy_environment_from_lookup` call returns.
pub type Lookup = unsafe extern "C" fn(context: *mut c_void, name: *const u8, name_len: usize, value: *mut Slice) -> bool;

/// Reads the proxies through `lookup` ([`ProxyEnvironment::from_lookup`]),
/// handing back a [`ProxyEnvironment`] the caller frees with
/// [`soyokaze_proxy_environment_free`].
///
/// `lookup` is called on this thread, before this call returns, once for
/// each variable tried. A value written as absent (a null `data`) counts as
/// unset, as returning false does. A value that is not UTF-8 is read with
/// U+FFFD in place of what does not decode, as [`ProxyEnvironment::read`]
/// reads the process environment, so it fails to parse rather than being
/// taken as unset.
///
/// # Safety
///
/// `lookup` must either be null or a function that keeps the contract of
/// [`Lookup`] for `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_environment_from_lookup(lookup: Option<Lookup>, context: *mut c_void, out: Option<&mut MaybeUninit<*mut ProxyEnvironment>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(lookup), Some(out)) = (lookup, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let read = |name: &str| {
            let mut value = Slice::ABSENT;
            // SAFETY: the caller promises `lookup` keeps `Lookup`'s contract
            // for `context`; `name` points to `name.len()` octets that live
            // for the call, and `value` to a live slice it may write.
            if !unsafe { lookup(context, name.as_ptr(), name.len(), &mut value) } {
                return None;
            }

            // SAFETY: `Lookup`'s contract makes the value it wrote null or
            // readable for its length until this call returns.
            unsafe { Slice::borrow(value.data, value.len) }.map(|octets| String::from_utf8_lossy(octets).into_owned())
        };

        ErrorHandle::complete(out, error, ProxyEnvironment::from_lookup(read).map(|environment| Box::into_raw(Box::new(environment))))
    })
}

/// Builds a [`ProxyEnvironment`] from its parts, each copied; a null proxy
/// means none, and a null `no_proxy` an empty list.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_new(http: Option<&Proxy>, https: Option<&Proxy>, all: Option<&Proxy>, no_proxy: Option<&NoProxy>) -> *mut ProxyEnvironment {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(ProxyEnvironment { http: http.cloned(), https: https.cloned(), all: all.cloned(), no_proxy: no_proxy.cloned().unwrap_or_default() }))
    })
}

/// Releases a [`ProxyEnvironment`].
///
/// # Safety
///
/// `environment` must come from one of the `soyokaze_proxy_environment_`
/// constructors and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_environment_free(environment: *mut ProxyEnvironment) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `environment` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(environment) }
    })
}

/// The proxy for `http` and `ws` targets, borrowed from `environment`, or
/// null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_http(environment: Option<&ProxyEnvironment>) -> *const Proxy {
    crate::ffi::Guard::run(move || {
        environment.and_then(|environment| environment.http.as_ref()).map_or(std::ptr::null(), |proxy| proxy)
    })
}

/// The proxy for `https` and `wss` targets, borrowed from `environment`, or
/// null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_https(environment: Option<&ProxyEnvironment>) -> *const Proxy {
    crate::ffi::Guard::run(move || {
        environment.and_then(|environment| environment.https.as_ref()).map_or(std::ptr::null(), |proxy| proxy)
    })
}

/// The proxy for targets the other two leave out, borrowed from
/// `environment`, or null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_all(environment: Option<&ProxyEnvironment>) -> *const Proxy {
    crate::ffi::Guard::run(move || {
        environment.and_then(|environment| environment.all.as_ref()).map_or(std::ptr::null(), |proxy| proxy)
    })
}

/// The hosts that go direct, borrowed from `environment`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_environment_no_proxy(environment: Option<&ProxyEnvironment>) -> *const NoProxy {
    crate::ffi::Guard::run(move || {
        environment.map_or(std::ptr::null(), |environment| &environment.no_proxy)
    })
}

/// The proxy for a request to `scheme://host:port`, borrowed from
/// `environment`, or null to go direct ([`ProxyEnvironment::select`]).
///
/// # Safety
///
/// `environment` must either be null or be a handle that has not been freed,
/// and `scheme` and `host` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_environment_select(environment: Option<&ProxyEnvironment>, scheme: *const u8, scheme_len: usize, host: *const u8, host_len: usize, port: u16) -> *const Proxy {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `scheme` is null or points to
        // `scheme_len` readable octets; `host` is null or points to
        // `host_len` readable octets; all of which outlive this call.
        let (Some(environment), Some(scheme), Some(host)) = (environment, unsafe { Slice::borrow_text(scheme, scheme_len) }, unsafe { Slice::borrow_text(host, host_len) }) else {
            return std::ptr::null();
        };

        environment.select(scheme, host, port).map_or(std::ptr::null(), |proxy| proxy)
    })
}
