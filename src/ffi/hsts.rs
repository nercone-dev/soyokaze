//! HTTP Strict Transport Security, from C.
//!
//! [`HSTSPolicy`] is the `Strict-Transport-Security` field itself, crossing
//! by value since it is three plain fields, and [`HSTSStore`] is the
//! client-side memory of which hosts insist on TLS — the same two halves as
//! [`crate::hsts`]. The store reads the clock itself, so the caller
//! never passes a timestamp.

use std::mem::MaybeUninit;

use std::time::Instant;

use crate::ffi::types::Limits;
use crate::ffi::{Buffer, Slice};
use crate::hsts::HSTSStore;

/// One `Strict-Transport-Security` policy.
///
/// The C half of [`HSTSPolicy`], field for field.
///
/// [`HSTSPolicy`]: crate::hsts::HSTSPolicy
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HSTSPolicy {
    /// How many seconds the policy holds for. Zero withdraws it.
    pub max_age: i64,
    /// Whether the policy covers subdomains as well as the host itself.
    pub include_subdomains: bool,
    /// Whether the host asks to be added to browser preload lists.
    pub preload: bool,
}

impl HSTSPolicy {
    /// The [`HSTSPolicy`] this stands for.
    ///
    /// [`HSTSPolicy`]: crate::hsts::HSTSPolicy
    pub fn parse(&self) -> crate::hsts::HSTSPolicy {
        crate::hsts::HSTSPolicy {
            max_age: self.max_age,
            include_subdomains: self.include_subdomains,
            preload: self.preload,
        }
    }

    /// The C half of `policy`.
    pub fn build(policy: &crate::hsts::HSTSPolicy) -> Self {
        Self {
            max_age: policy.max_age,
            include_subdomains: policy.include_subdomains,
            preload: policy.preload,
        }
    }
}

/// Reads a `Strict-Transport-Security` field value through `out`, returning
/// whether it parsed.
///
/// Refused when a directive repeats, when `max-age` is missing or malformed,
/// or when the text is null or not UTF-8 — a field that cannot be trusted
/// must not be acted on at all.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets, and
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hsts_policy_parse(value: *const u8, value_len: usize, out: Option<&mut MaybeUninit<HSTSPolicy>>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(out) = out else {
            return false;
        };

        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        match crate::hsts::HSTSPolicy::parse(value) {
            Some(policy) => {
                out.write(HSTSPolicy::build(&policy));
                true
            }
            None => false,
        }
    })
}

/// Writes the policy out as a field value, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_policy_build(policy: Option<&HSTSPolicy>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match policy {
            Some(policy) => Buffer::new(policy.parse().build().into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// Builds an empty [`HSTSStore`].
///
/// A null `limits` takes every default. The store reads the clock itself, so
/// lifetimes count from the moment a policy is learned.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_store_new(limits: Option<&Limits>) -> *mut HSTSStore {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(HSTSStore::new().with_limits(Limits::parse_or_default(limits))))
    })
}

/// Releases an [`HSTSStore`].
///
/// # Safety
///
/// `store` must come from `soyokaze_hsts_store_new` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hsts_store_free(store: *mut HSTSStore) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `store` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(store) }
    })
}

/// Takes in the `Strict-Transport-Security` field a response carried.
///
/// Ignored outright unless `secure` says the response arrived over a secure
/// transport. Returns whether the arguments were usable at all — an ignored
/// field still returns true.
///
/// # Safety
///
/// `store` must be a handle that has not been freed, and `host` and `header`
/// must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hsts_store_learn(store: Option<&HSTSStore>, host: *const u8, host_len: usize, header: *const u8, header_len: usize, secure: bool) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets; `header` is null or points to `header_len` readable
        // octets; all of which outlive this call.
        let (Some(store), Some(host), Some(header)) = (store, unsafe { Slice::borrow_text(host, host_len) }, unsafe { Slice::borrow_text(header, header_len) })
        else {
            return false;
        };

        store.learn(host, header, secure, Instant::now());
        true
    })
}

/// Whether `host` must be reached over TLS.
///
/// # Safety
///
/// `store` must either be null or be a handle that has not been freed, and
/// `host` must point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hsts_store_is_known_host(store: Option<&HSTSStore>, host: *const u8, host_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        let (Some(store), Some(host)) = (store, unsafe { Slice::borrow_text(host, host_len) }) else {
            return false;
        };

        store.is_known_host(host, Instant::now())
    })
}

/// Drops every entry that has expired.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_store_prune(store: Option<&HSTSStore>) {
    crate::ffi::Guard::run(move || {
        if let Some(store) = store {
            store.prune(Instant::now());
        }
    })
}

/// How many hosts one [`HSTSStore`] may remember unless told otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_default_max_entries() -> u32 {
    crate::ffi::Guard::run(move || {
        crate::hsts::HSTSLimits::default().max_hsts_entries
    })
}

/// A policy lasting `max_age` seconds, covering this host alone.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_policy_new(max_age: i64) -> HSTSPolicy {
    crate::ffi::Guard::run(move || {
        HSTSPolicy::build(&crate::hsts::HSTSPolicy::new(max_age))
    })
}

/// The form of a host name the store keys on, owned by the caller.
///
/// Strips surrounding brackets and any trailing root dot, and lowercases the
/// rest. Comes back empty with a null pointer for an empty name and for an IP
/// address, since HSTS applies to host names only.
///
/// # Safety
///
/// `host` must either be null or point to `host_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hsts_normalize(host: *const u8, host_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `host` is null or points to `host_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(host, host_len) }.and_then(HSTSStore::normalize) {
            Some(host) => Buffer::new(host.into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// How many hosts the store is remembering.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_store_len(store: Option<&HSTSStore>) -> usize {
    crate::ffi::Guard::run(move || {
        match store {
            Some(store) => crate::helpers::sync::Lock::on(&store.entries).len(),
            None => 0,
        }
    })
}

/// How many hosts the store may remember.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hsts_store_max_entries(store: Option<&HSTSStore>) -> u32 {
    crate::ffi::Guard::run(move || {
        store.map_or(0, |store| store.limits.max_hsts_entries)
    })
}
