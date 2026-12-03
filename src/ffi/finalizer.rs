//! Filling in the fields a message is expected to carry, from C.
//!
//! [`DateCache`] renders the `Date` field, caching the rendering for a whole
//! second because a busy server stamps one on every response.
//! [`ResponseFinalizer`] and [`RequestFinalizer`] are the two halves that put
//! the finishing fields on a message before it goes out — the same pair as
//! [`crate::finalizer`]. A connection runs both itself, so nothing here needs
//! calling for an ordinary exchange; it is here for a caller driving one by
//! hand.

use crate::codecs::date::{Civil, HTTPDate};
use crate::ffi::{Buffer, Slice};
use crate::types::{Message, Role};

pub use crate::finalizer::{DateCache, RequestFinalizer, ResponseFinalizer};

/// How many octets an HTTP-date is: `Sun, 06 Nov 1994 08:49:37 GMT`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_date_length() -> usize {
    crate::ffi::Guard::run(move || {
        HTTPDate::LENGTH
    })
}

/// The abbreviated day name at `index`, Sunday first, borrowed from the
/// library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_day_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(HTTPDate::DAYS.get(index).copied())
    })
}

/// The abbreviated month name at `index`, January first, borrowed from the
/// library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_month_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(HTTPDate::MONTHS.get(index).copied())
    })
}

/// The year, month and day a count of days since the epoch falls on.
///
/// # Safety
///
/// `year`, `month` and `day` must either be null or be writable. They stay
/// raw pointers because `month` and `day` share a type, and C may pass the
/// same pointer for both, which two `&mut` references may not be.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_civil_from_days(days: i64, year: *mut i64, month: *mut u32, day: *mut u32) {
    crate::ffi::Guard::run(move || {
        let civil = Civil::from_days(days);

        if !year.is_null() {
            // SAFETY: not null, and the caller promises it is writable.
            unsafe { year.write(civil.year) };
        }

        if !month.is_null() {
            // SAFETY: as for `year`; each write is done before the next starts,
            // so two arguments naming the same place is harmless.
            unsafe { month.write(u32::from(civil.month)) };
        }

        if !day.is_null() {
            // SAFETY: as for `month`.
            unsafe { day.write(u32::from(civil.day)) };
        }
    })
}

/// The IMF-fixdate for a Unix timestamp, owned by the caller.
///
/// Always 29 octets: `Sun, 06 Nov 1994 08:49:37 GMT`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_http_date(unix_seconds: u64) -> Buffer {
    crate::ffi::Guard::run(move || {
        Buffer::new(HTTPDate::format(unix_seconds).into_bytes())
    })
}

/// Builds a [`DateCache`], which renders at most once a second.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_date_cache_new() -> *mut DateCache {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(DateCache::new()))
    })
}

/// Releases a [`DateCache`].
///
/// # Safety
///
/// `cache` must come from [`soyokaze_date_cache_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_date_cache_free(cache: *mut DateCache) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `cache` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(cache) }
    })
}

/// The IMF-fixdate for now, owned by the caller.
///
/// Rendered once a second and handed back unchanged in between, which is what
/// a cache is for.
///
/// # Safety
///
/// `cache` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_date_cache_now(cache: Option<&DateCache>) -> Buffer {
    crate::ffi::Guard::run(move || {
        let cache = cache.unwrap_or(&DateCache);
        Buffer::new(cache.now().into_bytes())
    })
}

/// Builds a [`ResponseFinalizer`].
///
/// A null `hsts` finalizes without stamping a `Strict-Transport-Security`
/// field, which is what a server that does not insist on TLS wants.
///
/// # Safety
///
/// `hsts` must either be null or point to a readable [`HSTSPolicy`].
///
/// [`HSTSPolicy`]: crate::ffi::hsts::HSTSPolicy
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_response_finalizer_new(hsts: Option<&crate::ffi::hsts::HSTSPolicy>) -> *mut ResponseFinalizer {
    crate::ffi::Guard::run(move || {
        let hsts = hsts.map(|hsts| hsts.parse());
        Box::into_raw(Box::new(ResponseFinalizer::new(hsts)))
    })
}

/// Releases a [`ResponseFinalizer`].
///
/// # Safety
///
/// `finalizer` must come from [`soyokaze_response_finalizer_new`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_response_finalizer_free(finalizer: *mut ResponseFinalizer) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `finalizer` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(finalizer) }
    })
}

/// Puts the finishing fields on a message about to go out.
///
/// Does nothing unless `role` answers requests and the message is a response.
/// `secure` says whether the connection carrying it is one an HSTS policy may
/// be stamped on.
///
/// # Safety
///
/// `finalizer` and `message` must either be null or be handles that have not
/// been freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_response_finalizer_finalize(finalizer: Option<&ResponseFinalizer>, role: i32, secure: bool, message: Option<&mut Message>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(role) = Role::from_code(role) else {
            return false;
        };

        let (Some(finalizer), Some(message)) = (finalizer, message) else {
            return false;
        };

        finalizer.finalize(role, secure, message);
        true
    })
}

/// Builds a [`RequestFinalizer`] for `authority`.
///
/// A null `authority` finalizes without filling one in, which is what a caller
/// that has already set `Host` or `:authority` wants.
///
/// # Safety
///
/// `authority` must either be null or point to `authority_len` readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_request_finalizer_new(authority: *const u8, authority_len: usize) -> *mut RequestFinalizer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `authority` is null or points to
        // `authority_len` readable octets that outlive this call.
        Box::into_raw(Box::new(RequestFinalizer::new(unsafe { Slice::borrow_text(authority, authority_len) })))
    })
}

/// Releases a [`RequestFinalizer`].
///
/// # Safety
///
/// `finalizer` must come from [`soyokaze_request_finalizer_new`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_request_finalizer_free(finalizer: *mut RequestFinalizer) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `finalizer` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(finalizer) }
    })
}

/// The authority the finalizer fills in, borrowed from it.
///
/// # Safety
///
/// `finalizer` must either be null or be a handle that has not been freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_request_finalizer_authority(finalizer: Option<&RequestFinalizer>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(finalizer.and_then(|finalizer| finalizer.authority.as_deref()))
    })
}

/// Puts the finishing fields on a request about to go out.
///
/// Does nothing unless `role` sends requests and the message is a request.
///
/// # Safety
///
/// As [`soyokaze_response_finalizer_finalize`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_request_finalizer_finalize(finalizer: Option<&RequestFinalizer>, role: i32, message: Option<&mut Message>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(role) = Role::from_code(role) else {
            return false;
        };

        let (Some(finalizer), Some(message)) = (finalizer, message) else {
            return false;
        };

        finalizer.finalize(role, message);
        true
    })
}

/// Stamps the fields a response is expected to carry onto `message`.
///
/// The `Date` field comes from `cache`, or from the shared one when `cache` is
/// null; a null `hsts` stamps no `Strict-Transport-Security`.
///
/// # Safety
///
/// `message` must be a handle that has not been freed, and `cache` and `hsts`
/// must either be null or be readable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_finalize_response(message: Option<&mut Message>, cache: Option<&DateCache>, hsts: Option<&crate::ffi::hsts::HSTSPolicy>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(message) = message else {
            return false;
        };

        let policy = hsts.map(|hsts| hsts.parse());
        let cache = cache.unwrap_or(&DateCache);

        message.finalize_response(cache, policy.as_ref());
        true
    })
}

/// Fills in the fields a request is expected to carry.
///
/// Writes `Host` for HTTP/1.x and `:authority` above it, and `Accept-Encoding`
/// naming every coding the library decodes; whichever is already there is left
/// alone. A null `authority` leaves `Host` out, for a connection that was
/// built over a transport the caller already had and so knows none.
///
/// # Safety
///
/// `message` must be a handle that has not been freed, and `authority` must be
/// null or point to `authority_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_finalize_request(message: Option<&mut Message>, authority: *const u8, authority_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(message) = message else {
            return false;
        };

        // SAFETY: the caller promises `authority` is null or points to
        // `authority_len` readable octets that outlive this call.
        message.finalize_request(unsafe { Slice::borrow_text(authority, authority_len) });
        true
    })
}
