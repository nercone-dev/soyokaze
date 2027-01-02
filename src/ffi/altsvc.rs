//! HTTP Alternative Services (RFC 7838), from C.
//!
//! The same pieces as [`crate::altsvc`]: an [`AltSvc`] field value, each
//! [`AltService`] it names, and the [`AltSvcCache`] a client remembers them
//! in. The cache reads the clock itself, as the cookie jar and the HSTS store
//! do, so the caller never passes a timestamp.

use std::mem::MaybeUninit;
use std::time::Instant;

use crate::altsvc::{AltService, AltSvc, AltSvcCache};
use crate::ffi::Slice;
use crate::ffi::errors::{ErrorHandle, Status};

/// The ceilings an [`AltSvcCache`] keeps itself under.
///
/// The C half of [`AltSvcLimits`], field for field; each count means what
/// it means in Rust, zero included (a cache of zero origins holds nothing).
/// Start from [`soyokaze_altsvc_limits_default`].
///
/// [`AltSvcLimits`]: crate::altsvc::AltSvcLimits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AltSvcLimits {
    /// How many origins one cache may remember alternatives for.
    pub max_origins: usize,
    /// How many alternatives are kept for one origin.
    pub max_per_origin: usize,
}

impl AltSvcLimits {
    /// The [`AltSvcLimits`] this stands for.
    ///
    /// [`AltSvcLimits`]: crate::altsvc::AltSvcLimits
    pub fn parse(&self) -> crate::altsvc::AltSvcLimits {
        crate::altsvc::AltSvcLimits { max_origins: self.max_origins, max_per_origin: self.max_per_origin }
    }

    /// The C half of `limits`.
    pub fn build(limits: &crate::altsvc::AltSvcLimits) -> Self {
        Self { max_origins: limits.max_origins, max_per_origin: limits.max_per_origin }
    }
}

impl crate::ffi::Fallback for AltSvcLimits {
    fn fallback() -> Self {
        Self { max_origins: 0, max_per_origin: 0 }
    }
}

/// The default ceilings.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_limits_default() -> AltSvcLimits {
    crate::ffi::Guard::run(move || AltSvcLimits::build(&crate::altsvc::AltSvcLimits::default()))
}

/// How many seconds an alternative without `ma` stays fresh (RFC 7838
/// §3.1).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_default_max_age() -> u64 {
    crate::ffi::Guard::run(move || AltService::MAX_AGE)
}

/// The most alternatives read from one field.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_max_alternatives() -> usize {
    crate::ffi::Guard::run(move || AltSvc::MAX_ALTERNATIVES)
}

/// The longest a cache keeps an alternative, in seconds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_max_age() -> u64 {
    crate::ffi::Guard::run(move || AltSvcCache::MAX_AGE)
}

/// Reads one `alt-value` ([`AltService::parse`]), handing back an
/// [`AltService`] the caller frees with [`soyokaze_alt_service_free`].
///
/// Returns null when `member` is not a usable alternative, is null, or is
/// not UTF-8.
///
/// # Safety
///
/// `member` must either be null or point to `member_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alt_service_parse(member: *const u8, member_len: usize) -> *mut AltService {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `member` is null or points to
        // `member_len` readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(member, member_len) }.and_then(AltService::parse) {
            Some(service) => Box::into_raw(Box::new(service)),
            None => std::ptr::null_mut(),
        }
    })
}

/// Builds an [`AltService`] from its parts, as a struct literal does:
/// nothing is checked. A null `host` is the origin's own host.
///
/// Returns null when `protocol` is null, or either is not UTF-8.
///
/// # Safety
///
/// `protocol` and `host` must either be null or point to their stated number
/// of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alt_service_new(
    protocol: *const u8,
    protocol_len: usize,
    host: *const u8,
    host_len: usize,
    port: u16,
    max_age: u64,
    persist: bool,
) -> *mut AltService {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `protocol` is null or points to
        // `protocol_len` readable octets, which outlive this call.
        let Some(protocol) = (unsafe { Slice::borrow_text(protocol, protocol_len) }) else {
            return std::ptr::null_mut();
        };

        let host = if host.is_null() {
            None
        } else {
            // SAFETY: the caller promises `host` is null or points to
            // `host_len` readable octets, which outlive this call.
            match unsafe { Slice::borrow_text(host, host_len) } {
                Some(host) => Some(host.to_owned()),
                None => return std::ptr::null_mut(),
            }
        };

        Box::into_raw(Box::new(AltService { protocol: protocol.to_owned(), host, port, max_age, persist }))
    })
}

/// Releases an [`AltService`].
///
/// # Safety
///
/// `service` must come from [`soyokaze_alt_service_parse`],
/// [`soyokaze_alt_service_new`] or [`soyokaze_altsvc_cache_lookup`] and not
/// have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alt_service_free(service: *mut AltService) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `service` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(service) }
    })
}

/// The ALPN protocol id, percent-decoded, borrowed from `service`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_protocol(service: Option<&AltService>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(service.map(|service| service.protocol.as_str())))
}

/// The host to connect to, borrowed from `service`; absent when it is the
/// origin's own.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_host(service: Option<&AltService>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(service.and_then(|service| service.host.as_deref())))
}

/// The port to connect to.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_port(service: Option<&AltService>) -> u16 {
    crate::ffi::Guard::run(move || service.map_or(0, |service| service.port))
}

/// How many seconds the alternative stays fresh after it was received.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_max_age(service: Option<&AltService>) -> u64 {
    crate::ffi::Guard::run(move || service.map_or(0, |service| service.max_age))
}

/// Whether `persist=1` was given.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_persist(service: Option<&AltService>) -> bool {
    crate::ffi::Guard::run(move || service.is_some_and(|service| service.persist))
}

/// Whether two alternatives are the same one: the same protocol, host and
/// port ([`AltService::same`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_alt_service_same(service: Option<&AltService>, other: Option<&AltService>) -> bool {
    crate::ffi::Guard::run(move || match (service, other) {
        (Some(service), Some(other)) => service.same(other),
        _ => false,
    })
}

/// The `Alt-Used` value naming the alternative, for a request made over it
/// to an origin whose host is `origin_host` ([`AltService::alt_used`]); an
/// empty buffer when either is null or `origin_host` is not UTF-8. The
/// caller frees it with `soyokaze_buffer_free`.
///
/// # Safety
///
/// `origin_host` must either be null or point to `origin_host_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_alt_service_alt_used(service: Option<&AltService>, origin_host: *const u8, origin_host_len: usize) -> crate::ffi::Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `origin_host` is null or points to
        // `origin_host_len` readable octets that outlive this call.
        match (service, unsafe { Slice::borrow_text(origin_host, origin_host_len) }) {
            (Some(service), Some(origin_host)) => crate::ffi::Buffer::new(service.alt_used(origin_host).into_bytes()),
            _ => crate::ffi::Buffer::EMPTY,
        }
    })
}

/// Reads an `Alt-Svc` field value ([`AltSvc::parse`]), handing back an
/// [`AltSvc`] the caller frees with [`soyokaze_altsvc_free`].
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_parse(
    value: *const u8,
    value_len: usize,
    out: Option<&mut MaybeUninit<*mut AltSvc>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, AltSvc::parse(value).map(|field| Box::into_raw(Box::new(field))))
    })
}

/// Builds the field `clear` ([`AltSvc::Clear`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_new_clear() -> *mut AltSvc {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(AltSvc::Clear)))
}

/// Builds a field naming `count` alternatives, each copied, in the order
/// given ([`AltSvc::Services`]).
///
/// Returns null for an empty array or a null entry, since the field names
/// at least one alternative.
///
/// # Safety
///
/// `services` must either be null or point to `count` readable pointers,
/// each null or an alternative handle that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_new_services(services: *const *const AltService, count: usize) -> *mut AltSvc {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `services` is null or points to `count`
        // readable pointers that outlive this call; a pointer is valid for
        // every bit pattern.
        let pointers = unsafe { Slice::array(services, count) };
        if pointers.is_empty() {
            return std::ptr::null_mut();
        }

        let mut copied = Vec::with_capacity(pointers.len());
        for &pointer in pointers {
            // SAFETY: the caller promises each entry is null or a live
            // alternative handle, which is only read for this call.
            let Some(service) = (unsafe { pointer.as_ref() }) else {
                return std::ptr::null_mut();
            };
            copied.push(service.clone());
        }

        Box::into_raw(Box::new(AltSvc::Services(copied)))
    })
}

/// Releases an [`AltSvc`].
///
/// # Safety
///
/// `field` must come from one of the `soyokaze_altsvc_` constructors and not
/// have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_free(field: *mut AltSvc) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `field` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(field) }
    })
}

/// Takes `age` seconds off the freshness of every alternative, down to none:
/// what is left of a field that was generated that long ago
/// ([`AltSvc::aged`]). False when `field` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_aged(field: Option<&mut AltSvc>, age: u64) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(field) = field else {
            return false;
        };

        *field = std::mem::replace(field, AltSvc::Clear).aged(age);
        true
    })
}

/// Whether the field is `clear`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_is_clear(field: Option<&AltSvc>) -> bool {
    crate::ffi::Guard::run(move || matches!(field, Some(AltSvc::Clear)))
}

/// How many alternatives the field names; zero for `clear`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_count(field: Option<&AltSvc>) -> usize {
    crate::ffi::Guard::run(move || match field {
        Some(AltSvc::Services(services)) => services.len(),
        _ => 0,
    })
}

/// The alternative at `index`, in the server's order of preference,
/// borrowed from `field` and valid until it is freed; null past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_get(field: Option<&AltSvc>, index: usize) -> *const AltService {
    crate::ffi::Guard::run(move || match field {
        Some(AltSvc::Services(services)) => services.get(index).map_or(std::ptr::null(), |service| service),
        _ => std::ptr::null(),
    })
}

/// Builds an empty [`AltSvcCache`] bounded by `limits`, or by the defaults
/// for a null `limits`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_new(limits: Option<&AltSvcLimits>) -> *mut AltSvcCache {
    crate::ffi::Guard::run(move || {
        let limits = limits.map_or_else(crate::altsvc::AltSvcLimits::default, AltSvcLimits::parse);
        Box::into_raw(Box::new(AltSvcCache::new().with_limits(limits)))
    })
}

/// Releases an [`AltSvcCache`].
///
/// # Safety
///
/// `cache` must come from [`soyokaze_altsvc_cache_new`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_cache_free(cache: *mut AltSvcCache) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `cache` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(cache) }
    })
}

/// The ceilings the cache keeps itself under; all zero for a null `cache`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_limits(cache: Option<&AltSvcCache>) -> AltSvcLimits {
    crate::ffi::Guard::run(move || match cache {
        Some(cache) => AltSvcLimits::build(&cache.limits),
        None => AltSvcLimits { max_origins: 0, max_per_origin: 0 },
    })
}

/// Takes in the `Alt-Svc` field a response from `origin` carried, as of now
/// ([`AltSvcCache::learn`]). Returns whether the arguments were usable.
///
/// # Safety
///
/// `cache` and `field` must either be null or be handles that have not been
/// freed, and `origin` must either be null or point to `origin_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_cache_learn(cache: Option<&AltSvcCache>, origin: *const u8, origin_len: usize, field: Option<&AltSvc>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `origin` is null or points to
        // `origin_len` readable octets, which outlive this call.
        let (Some(cache), Some(origin), Some(field)) = (cache, unsafe { Slice::borrow_text(origin, origin_len) }, field) else {
            return false;
        };

        cache.learn(origin, field, Instant::now());
        true
    })
}

/// A copy of the alternative to try for `origin` with the ALPN protocol id
/// `protocol`, as of now ([`AltSvcCache::lookup`]), owned by the caller and
/// freed with [`soyokaze_alt_service_free`]; null when there is none.
///
/// # Safety
///
/// `cache` must either be null or be a handle that has not been freed, and
/// `origin` and `protocol` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_cache_lookup(
    cache: Option<&AltSvcCache>,
    origin: *const u8,
    origin_len: usize,
    protocol: *const u8,
    protocol_len: usize,
) -> *mut AltService {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `origin` is null or points to
        // `origin_len` readable octets; `protocol` is null or points to
        // `protocol_len` readable octets; all of which outlive this call.
        let (Some(cache), Some(origin), Some(protocol)) =
            (cache, unsafe { Slice::borrow_text(origin, origin_len) }, unsafe { Slice::borrow_text(protocol, protocol_len) })
        else {
            return std::ptr::null_mut();
        };

        match cache.lookup(origin, protocol, Instant::now()) {
            Some(service) => Box::into_raw(Box::new(service)),
            None => std::ptr::null_mut(),
        }
    })
}

/// Removes one alternative of `origin`, matched by protocol, host and port
/// ([`AltSvcCache::forget`]). Returns whether the arguments were usable.
///
/// # Safety
///
/// `cache` and `service` must either be null or be handles that have not
/// been freed, and `origin` must either be null or point to `origin_len`
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_altsvc_cache_forget(cache: Option<&AltSvcCache>, origin: *const u8, origin_len: usize, service: Option<&AltService>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `origin` is null or points to
        // `origin_len` readable octets, which outlive this call.
        let (Some(cache), Some(origin), Some(service)) = (cache, unsafe { Slice::borrow_text(origin, origin_len) }, service) else {
            return false;
        };

        cache.forget(origin, service);
        true
    })
}

/// Removes every alternative not marked `persist=1`
/// ([`AltSvcCache::network_changed`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_network_changed(cache: Option<&AltSvcCache>) {
    crate::ffi::Guard::run(move || {
        if let Some(cache) = cache {
            cache.network_changed();
        }
    })
}

/// Drops every alternative that has expired, and every origin left with
/// none ([`AltSvcCache::prune`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_prune(cache: Option<&AltSvcCache>) {
    crate::ffi::Guard::run(move || {
        if let Some(cache) = cache {
            cache.prune(Instant::now());
        }
    })
}

/// Removes everything.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_clear(cache: Option<&AltSvcCache>) {
    crate::ffi::Guard::run(move || {
        if let Some(cache) = cache {
            cache.clear();
        }
    })
}

/// How many origins have alternatives held, expired ones included until a
/// prune or a lookup drops them.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_altsvc_cache_len(cache: Option<&AltSvcCache>) -> usize {
    crate::ffi::Guard::run(move || cache.map_or(0, AltSvcCache::len))
}
