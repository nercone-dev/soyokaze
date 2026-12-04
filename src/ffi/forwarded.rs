//! Who a request came from, behind proxies that are trusted, from C.
//!
//! [`soyokaze_trusted_proxies_resolve`] is [`TrustedProxies::resolve`]:
//! `Forwarded` (RFC 7239) or `X-Forwarded-*` read only when the peer is one
//! of the networks given. [`soyokaze_forwarded_parse`] reads a `Forwarded`
//! field on its own.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::forwarded::{Forwarded, ForwardedClient, ForwardedElement, ForwardingFields, TrustedProxies};
use crate::types::Message;

/// The elements of one `Forwarded` field, as [`soyokaze_forwarded_parse`]
/// read them.
pub struct ForwardedList(pub Vec<ForwardedElement>);

/// Trusts the networks listed, each an address or an address and prefix
/// length (`10.0.0.0/8`, `::1`), as [`TrustedProxies::parse`] reads them.
///
/// `unix` trusts a peer on a Unix socket as well. A null `networks` lists
/// none.
///
/// # Safety
///
/// `networks` must either be null or point to `network_count` readable
/// slices whose own pointers are valid, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_trusted_proxies_new(networks: *const Slice, network_count: usize, unix: bool, out: Option<&mut MaybeUninit<*mut TrustedProxies>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `networks` is null or points to
        // `network_count` readable slices.
        let networks = unsafe { Slice::array(networks, network_count) };
        // SAFETY: each slice points to its stated number of readable octets,
        // as the caller promises.
        let Some(networks) = networks.iter().map(|slice| unsafe { Slice::borrow_text(slice.data, slice.len) }).collect::<Option<Vec<_>>>() else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = TrustedProxies::parse(&networks).map(|proxies| Box::into_raw(Box::new(TrustedProxies { unix, ..proxies })));
        ErrorHandle::complete(out, error, result)
    })
}

/// Releases a [`TrustedProxies`].
///
/// # Safety
///
/// `proxies` must come from [`soyokaze_trusted_proxies_new`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_trusted_proxies_free(proxies: *mut TrustedProxies) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `proxies` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(proxies) }
    })
}

/// Sets the most forwarding entries read from one request:
/// [`TrustedProxies::max_hops`]. Zero takes the default, 32.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_trusted_proxies_set_max_hops(proxies: Option<&mut TrustedProxies>, max_hops: usize) {
    crate::ffi::Guard::run(move || {
        if let Some(proxies) = proxies {
            proxies.max_hops = if max_hops == 0 { Forwarded::MAX_ELEMENTS } else { max_hops };
        }
    })
}

/// Sets the fields the trusted proxies write, and so the only ones read:
/// [`TrustedProxies::fields`]. `0` is [`ForwardingFields::XForwarded`] (the
/// default) and `1` is [`ForwardingFields::Forwarded`]. Returns false, and
/// changes nothing, for any other value or a null `proxies`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_trusted_proxies_set_fields(proxies: Option<&mut TrustedProxies>, fields: u8) -> bool {
    crate::ffi::Guard::run(move || {
        let fields = match fields {
            0 => ForwardingFields::XForwarded,
            1 => ForwardingFields::Forwarded,
            _ => return false,
        };

        match proxies {
            Some(proxies) => {
                proxies.fields = fields;
                true
            }
            None => false,
        }
    })
}

/// Whether a peer is a trusted proxy: [`TrustedProxies::trusts`]. An
/// absent `address` is a peer on a Unix socket; one that is not an IP
/// address is not trusted.
///
/// # Safety
///
/// `address` must either be null or point to `address_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_trusted_proxies_trusts(proxies: Option<&TrustedProxies>, address: *const u8, address_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(proxies) = proxies else {
            return false;
        };

        // SAFETY: the caller promises `address` is null or points to
        // `address_len` readable octets.
        match unsafe { Slice::borrow_text(address, address_len) } {
            None => proxies.trusts(None),
            Some(address) => address.parse().is_ok_and(|address| proxies.trusts(Some(address))),
        }
    })
}

/// Who sent `message`, a request a server received:
/// [`TrustedProxies::resolve`] over its client address and its fields.
/// Returns a handle the caller frees with
/// [`soyokaze_forwarded_client_free`], or null when either argument is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_trusted_proxies_resolve(proxies: Option<&TrustedProxies>, message: Option<&Message>) -> *mut ForwardedClient {
    crate::ffi::Guard::run(move || {
        let (Some(proxies), Some(message)) = (proxies, message) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(proxies.resolve(message.client, &message.headers)))
    })
}

/// Releases a [`ForwardedClient`].
///
/// # Safety
///
/// `client` must come from [`soyokaze_trusted_proxies_resolve`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_forwarded_client_free(client: *mut ForwardedClient) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `client` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(client) }
    })
}

/// The client's address as text, owned by the caller; empty when it is not
/// known.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_client_address(client: Option<&ForwardedClient>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match client.and_then(|client| client.address) {
            Some(address) => Buffer::new(address.to_string().into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// The client's port, or -1 when it is not known.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_client_port(client: Option<&ForwardedClient>) -> i32 {
    crate::ffi::Guard::run(move || {
        client.and_then(|client| client.port).map_or(-1, i32::from)
    })
}

/// The scheme the client used, lent by the handle; absent when no trusted
/// proxy reported one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_client_proto(client: Option<&ForwardedClient>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(client.and_then(|client| client.proto.as_deref()))
    })
}

/// The `Host` the client asked for, lent by the handle; absent when no
/// trusted proxy reported one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_client_host(client: Option<&ForwardedClient>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(client.and_then(|client| client.host.as_deref()))
    })
}

/// How many trusted proxies the request passed through.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_client_hops(client: Option<&ForwardedClient>) -> usize {
    crate::ffi::Guard::run(move || {
        client.map_or(0, |client| client.hops)
    })
}

/// Reads a `Forwarded` field value (RFC 7239 §4): [`Forwarded::parse`],
/// holding it to `max` elements, zero taking the default (32).
///
/// # Safety
///
/// `value` must point to `value_len` readable octets, and `out` must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_forwarded_parse(value: *const u8, value_len: usize, max: usize, out: Option<&mut MaybeUninit<*mut ForwardedList>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let max = if max == 0 { Forwarded::MAX_ELEMENTS } else { max };
        ErrorHandle::complete(out, error, Forwarded::parse(value, max).map(|elements| Box::into_raw(Box::new(ForwardedList(elements)))))
    })
}

/// Releases a [`ForwardedList`].
///
/// # Safety
///
/// `list` must come from [`soyokaze_forwarded_parse`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_forwarded_free(list: *mut ForwardedList) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `list` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(list) }
    })
}

/// How many elements the field held.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_count(list: Option<&ForwardedList>) -> usize {
    crate::ffi::Guard::run(move || {
        list.map_or(0, |list| list.0.len())
    })
}

/// One parameter of element `index`, lent by the handle: `0` for `by`, `1`
/// for `for`, `2` for `host` and `3` for `proto`. Absent when the element
/// does not carry it, or past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_forwarded_parameter(list: Option<&ForwardedList>, index: usize, parameter: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        let Some(element) = list.and_then(|list| list.0.get(index)) else {
            return Slice::ABSENT;
        };

        let value = match parameter {
            0 => &element.forwarded_by,
            1 => &element.forwarded_for,
            2 => &element.host,
            3 => &element.proto,
            _ => return Slice::ABSENT,
        };

        Slice::maybe(value.as_deref())
    })
}
