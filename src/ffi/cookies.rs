//! Cookies, from C.
//!
//! [`Cookie`] and [`SetCookie`] are the two sides of the exchange — what a
//! client sends and what a server sets — and [`CookieJar`] is the client-side
//! store that turns one into the other across requests, exactly as
//! [`crate::cookies`] arranges them. The jar reads the clock itself, so the
//! caller never passes a timestamp.

use std::mem::MaybeUninit;
use std::time::Instant;

use crate::cookies::{Cookie, CookieJar, PublicSuffixList, SameSite, SetCookie};
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::types::Limits;
use crate::ffi::{Buffer, Slice};
use crate::types::URL;

/// Builds an empty `Cookie` field: no pairs yet.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_new() -> *mut Cookie {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(Cookie::new())))
}

/// Reads a `Cookie` field value.
///
/// Parsing never fails — a malformed field yields whatever pairs could be read
/// from it. Returns null only when `value` is null or not UTF-8.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_parse(value: *const u8, value_len: usize) -> *mut Cookie {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(value, value_len) } {
            Some(value) => Box::into_raw(Box::new(Cookie::parse(value))),
            None => std::ptr::null_mut(),
        }
    })
}

/// [`soyokaze_cookie_parse`] for a field value as it arrived, which need not
/// be UTF-8: a pair that is not is skipped, and the others are still read.
/// Returns null only when `value` is null.
///
/// # Safety
///
/// As [`soyokaze_cookie_parse`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_parse_bytes(value: *const u8, value_len: usize) -> *mut Cookie {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow(value, value_len) } {
            Some(value) => Box::into_raw(Box::new(Cookie::parse_bytes(value))),
            None => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`Cookie`].
///
/// # Safety
///
/// `cookie` must come from `soyokaze_cookie_new` or `soyokaze_cookie_parse`
/// and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_free(cookie: *mut Cookie) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `cookie` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(cookie) }
    })
}

/// How many pairs the field holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_count(cookie: Option<&Cookie>) -> usize {
    crate::ffi::Guard::run(move || cookie.map_or(0, |cookie| cookie.pairs.len()))
}

/// The name of the pair at `index`, borrowed from `cookie`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_name(cookie: Option<&Cookie>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.and_then(|cookie| cookie.pairs.get(index)).map(|(name, _)| name.as_str())))
}

/// The value of the pair at `index`, borrowed from `cookie`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_value(cookie: Option<&Cookie>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.and_then(|cookie| cookie.pairs.get(index)).map(|(_, value)| value.as_str())))
}

/// The value stored under this exact name, borrowed from `cookie`.
///
/// Absent when no pair carries the name.
///
/// # Safety
///
/// `cookie` must either be null or be a handle that has not been freed, and
/// `name` must point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_get(cookie: Option<&Cookie>, name: *const u8, name_len: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        let Some(name) = (unsafe { Slice::borrow_text(name, name_len) }) else {
            return Slice::ABSENT;
        };

        Slice::maybe(cookie.and_then(|cookie| cookie.get(name)))
    })
}

/// Adds a pair at the end.
///
/// Returns whether it was added; it is refused when an argument is null or is
/// not UTF-8.
///
/// # Safety
///
/// `cookie` must either be null or be a handle that has not been freed, and
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_append(cookie: Option<&mut Cookie>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(cookie), Some(name), Some(value)) = (cookie, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) })
        else {
            return false;
        };

        cookie.pairs.push((name.to_owned(), value.to_owned()));
        true
    })
}

/// Writes the pairs back out as a `Cookie` field value, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_build(cookie: Option<&Cookie>) -> Buffer {
    crate::ffi::Guard::run(move || match cookie {
        Some(cookie) => Buffer::new(cookie.build().into_bytes()),
        None => Buffer::EMPTY,
    })
}

/// Builds a cookie with no attributes set.
///
/// Returns null when an argument is null or not UTF-8.
///
/// # Safety
///
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_new(name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> *mut SetCookie {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(name), Some(value)) = (unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(SetCookie::new(name, value)))
    })
}

/// Reads a `Set-Cookie` field value.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_parse(
    value: *const u8,
    value_len: usize,
    out: Option<&mut MaybeUninit<*mut SetCookie>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets that outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, SetCookie::parse(value).map(|cookie| Box::into_raw(Box::new(cookie))))
    })
}

/// Releases a [`SetCookie`].
///
/// # Safety
///
/// `cookie` must come from `soyokaze_setcookie_new` or
/// `soyokaze_setcookie_parse` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_free(cookie: *mut SetCookie) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `cookie` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(cookie) }
    })
}

/// The cookie name, borrowed from `cookie`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_name(cookie: Option<&SetCookie>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.map(|cookie| cookie.name.as_str())))
}

/// The cookie value, borrowed from `cookie`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_value(cookie: Option<&SetCookie>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.map(|cookie| cookie.value.as_str())))
}

/// The `Expires` attribute, verbatim, or absent when there is none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_expires(cookie: Option<&SetCookie>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.and_then(|cookie| cookie.expires.as_deref())))
}

/// Reads the `Max-Age` attribute through `out`, returning whether it is set.
///
/// `out` is written only when the attribute is there, so a caller may pass
/// null just to test for its presence.
///
/// # Safety
///
/// `cookie` must either be null or be a handle that has not been freed, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_max_age(cookie: Option<&SetCookie>, out: Option<&mut MaybeUninit<i64>>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(max_age) = cookie.and_then(|cookie| cookie.max_age) else {
            return false;
        };

        if let Some(out) = out {
            out.write(max_age);
        }

        true
    })
}

/// The `Domain` attribute, or absent when the cookie is host-only.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_domain(cookie: Option<&SetCookie>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.and_then(|cookie| cookie.domain.as_deref())))
}

/// The `Path` attribute, or absent when the default path applies.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_path(cookie: Option<&SetCookie>) -> Slice {
    crate::ffi::Guard::run(move || Slice::maybe(cookie.and_then(|cookie| cookie.path.as_deref())))
}

/// Whether the `Secure` attribute is set.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_secure(cookie: Option<&SetCookie>) -> bool {
    crate::ffi::Guard::run(move || cookie.is_some_and(|cookie| cookie.secure))
}

/// Whether the `HttpOnly` attribute is set.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_httponly(cookie: Option<&SetCookie>) -> bool {
    crate::ffi::Guard::run(move || cookie.is_some_and(|cookie| cookie.http_only))
}

/// The `SameSite` attribute: `0` Strict, `1` Lax, `2` None, `-1` unset.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_samesite(cookie: Option<&SetCookie>) -> i32 {
    crate::ffi::Guard::run(move || match cookie.and_then(|cookie| cookie.same_site) {
        Some(SameSite::Strict) => 0,
        Some(SameSite::Lax) => 1,
        Some(SameSite::None) => 2,
        None => -1,
    })
}

/// Replaces the cookie value.
///
/// # Safety
///
/// `cookie` must either be null or be a handle that has not been freed, and
/// `value` must point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_set_value(cookie: Option<&mut SetCookie>, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let (Some(cookie), Some(value)) = (cookie, unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        cookie.value = value.to_owned();
        true
    })
}

/// Sets the `Expires` attribute, or clears it with a null `value`.
///
/// # Safety
///
/// As [`soyokaze_setcookie_set_value`], except that a null `value` is allowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_set_expires(cookie: Option<&mut SetCookie>, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        if value.is_null() {
            cookie.expires = None;
            return true;
        }

        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        cookie.expires = Some(value.to_owned());
        true
    })
}

/// Sets the `Max-Age` attribute, or clears it when `present` is false.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_set_max_age(cookie: Option<&mut SetCookie>, present: bool, max_age: i64) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        cookie.max_age = present.then_some(max_age);
        true
    })
}

/// Sets the `Domain` attribute, or clears it with a null `value`.
///
/// # Safety
///
/// As [`soyokaze_setcookie_set_expires`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_set_domain(cookie: Option<&mut SetCookie>, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        if value.is_null() {
            cookie.domain = None;
            return true;
        }

        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        cookie.domain = Some(value.to_owned());
        true
    })
}

/// Sets the `Path` attribute, or clears it with a null `value`.
///
/// # Safety
///
/// As [`soyokaze_setcookie_set_expires`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_set_path(cookie: Option<&mut SetCookie>, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        if value.is_null() {
            cookie.path = None;
            return true;
        }

        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        let Some(value) = (unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        cookie.path = Some(value.to_owned());
        true
    })
}

/// Sets or clears the `Secure` attribute.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_set_secure(cookie: Option<&mut SetCookie>, secure: bool) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        cookie.secure = secure;
        true
    })
}

/// Sets or clears the `HttpOnly` attribute.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_set_httponly(cookie: Option<&mut SetCookie>, http_only: bool) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        cookie.http_only = http_only;
        true
    })
}

/// Sets the `SameSite` attribute: `0` Strict, `1` Lax, `2` None, `-1` unset.
///
/// Any other number is refused.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_set_samesite(cookie: Option<&mut SetCookie>, same_site: i32) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(cookie) = cookie else {
            return false;
        };

        cookie.same_site = match same_site {
            0 => Some(SameSite::Strict),
            1 => Some(SameSite::Lax),
            2 => Some(SameSite::None),
            -1 => None,
            _ => return false,
        };

        true
    })
}

/// Writes the cookie out as a `Set-Cookie` field value, owned by the caller.
///
/// # Safety
///
/// `cookie` must be a handle that has not been freed, and `out` must be
/// writable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_setcookie_build(
    cookie: Option<&SetCookie>,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(cookie), Some(out)) = (cookie, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, cookie.build().map(|value| Buffer::new(value.into_bytes())))
    })
}

/// Builds an empty [`CookieJar`].
///
/// A null `limits` takes every default. The jar reads the clock itself, so
/// lifetimes count from the moment a cookie is learned.
///
/// # Safety
///
/// `limits` must either be null or point to a readable [`Limits`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_new(limits: Option<&Limits>) -> *mut CookieJar {
    crate::ffi::Guard::run(move || Box::into_raw(Box::new(CookieJar::new().with_limits(Limits::parse_or_default(limits)))))
}

/// Releases a [`CookieJar`].
///
/// # Safety
///
/// `jar` must come from `soyokaze_cookiejar_new` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookiejar_free(jar: *mut CookieJar) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `jar` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(jar) }
    })
}

/// Takes in the `Set-Cookie` values a response for `url` carried.
///
/// Values that do not parse are skipped rather than failing the whole batch.
/// Returns whether the arguments were usable at all.
///
/// # Safety
///
/// `jar` and `url` must be handles that have not been freed, and `values`
/// must point to `value_count` readable slices whose own pointers are valid
/// UTF-8 text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookiejar_learn(jar: Option<&CookieJar>, url: Option<&URL>, values: *const Slice, value_count: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let (Some(jar), Some(url)) = (jar, url) else {
            return false;
        };

        // SAFETY: the caller promises `values` is null or points to
        // `value_count` readable slices that outlive this call.
        let values = unsafe { Slice::array(values, value_count) };

        let mut parsed = Vec::with_capacity(values.len());
        for slice in values {
            // SAFETY: the caller promises each slice's `data` is null or points
            // to `len` readable octets that outlive this call.
            let Some(value) = (unsafe { Slice::borrow_text(slice.data, slice.len) }) else {
                return false;
            };
            parsed.push(value);
        }

        jar.learn(url, &parsed, Instant::now());
        true
    })
}

/// The `Cookie` field value for a request to `url`, owned by the caller.
///
/// An empty buffer with a null pointer means no cookie matched.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_cookie(jar: Option<&CookieJar>, url: Option<&URL>) -> Buffer {
    crate::ffi::Guard::run(move || {
        let (Some(jar), Some(url)) = (jar, url) else {
            return Buffer::EMPTY;
        };

        match jar.cookie(url, Instant::now()) {
            Some(value) => Buffer::new(value.into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// Gives the jar a Public Suffix List, read from `text` in the list's own
/// format (<https://publicsuffix.org/list/>), to refuse `Domain` attributes
/// by (RFC 6265 §5.3 step 5).
///
/// A jar starts with the copy built into the library
/// (`soyokaze_bundled_suffixes_*`), which goes stale; a caller that keeps a
/// fresher copy hands it over here.
/// Works on a client's jar too (`soyokaze_client_jar`). Cookies already
/// stored are kept. Returns false when an argument is null or `text` is not
/// UTF-8, leaving the jar as it was.
///
/// # Safety
///
/// `jar` must either be null or be a handle that has not been freed, and
/// `text` must point to `text_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookiejar_set_public_suffixes(jar: Option<&CookieJar>, text: *const u8, text_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `text` is null or points to `text_len`
        // readable octets, which outlive this call.
        let (Some(jar), Some(text)) = (jar, unsafe { Slice::borrow_text(text, text_len) }) else {
            return false;
        };

        jar.set_suffixes(std::sync::Arc::new(PublicSuffixList::parse(text)));
        true
    })
}

/// Whether the jar takes `domain` for a public suffix, by the list it was
/// given or, with none, by the single-label rule.
///
/// `domain` is compared as given: lowercase, no leading or trailing dot.
///
/// # Safety
///
/// `jar` must either be null or be a handle that has not been freed, and
/// `domain` must point to `domain_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookiejar_is_public_suffix(jar: Option<&CookieJar>, domain: *const u8, domain_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `domain` is null or points to `domain_len`
        // readable octets, which outlive this call.
        let (Some(jar), Some(domain)) = (jar, unsafe { Slice::borrow_text(domain, domain_len) }) else {
            return false;
        };

        jar.suffixes().is_public_suffix(domain)
    })
}

/// Drops every cookie that has expired.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_prune(jar: Option<&CookieJar>) {
    crate::ffi::Guard::run(move || {
        if let Some(jar) = jar {
            jar.prune(Instant::now());
        }
    })
}

/// How many cookies one jar may hold unless told otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_default_max_cookies() -> u32 {
    crate::ffi::Guard::run(move || crate::cookies::CookieLimits::default().max_cookies)
}

/// How many cookies one jar may hold per registrable domain unless told
/// otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_default_max_cookies_per_domain() -> u16 {
    crate::ffi::Guard::run(move || crate::cookies::CookieLimits::default().max_cookies_per_domain)
}

/// Whether an octet separates cookie pairs rather than belonging to one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookie_is_separator(octet: u8) -> bool {
    crate::ffi::Guard::run(move || Cookie::is_separator(octet))
}

/// How a `SameSite` attribute is written out, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_samesite_name(same_site: i32) -> Slice {
    crate::ffi::Guard::run(move || match SameSite::from_code(same_site) {
        Some(same_site) => Slice::text(same_site.as_str()),
        None => Slice::ABSENT,
    })
}

/// The `SameSite` attribute a name spells out, or `-1` when it spells none.
///
/// The name is matched case-insensitively, as the attribute is written.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_samesite_parse(name: *const u8, name_len: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(name, name_len) }.and_then(SameSite::parse) {
            Some(same_site) => same_site as i32,
            None => -1,
        }
    })
}

impl SameSite {
    /// The attribute a wire code names, or `None` when it names none.
    ///
    /// A negative code stands for an absent attribute, which is how a caller
    /// says the cookie carries none.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Strict,
            1 => Self::Lax,
            2 => Self::None,
            _ => return None,
        })
    }
}

/// Reads a `Max-Age` attribute, writing the seconds through `out`.
///
/// Returns whether it parsed. A value that is not a run of digits, optionally
/// signed, is refused; one too large to hold saturates rather than wrapping.
///
/// # Safety
///
/// `text` must either be null or point to `text_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_setcookie_age(text: *const u8, text_len: usize, out: Option<&mut MaybeUninit<i64>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `text` is null or points to `text_len`
        // readable octets that outlive this call.
        let Some(age) = unsafe { Slice::borrow_text(text, text_len) }.and_then(SetCookie::age) else {
            return false;
        };

        if let Some(out) = out {
            out.write(age);
        }

        true
    })
}

/// Whether a cookie's `Path` covers a request target.
///
/// # Safety
///
/// `target` and `path` must either be null or point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_path_matches(target: *const u8, target_len: usize, path: *const u8, path_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `target` is null or points to `target_len`
        // readable octets; `path` is null or points to `path_len` readable octets;
        // all of which outlive this call.
        let (Some(target), Some(path)) = (unsafe { Slice::borrow_text(target, target_len) }, unsafe { Slice::borrow_text(path, path_len) }) else {
            return false;
        };

        crate::cookies::StoredCookie::path_matches(target, path)
    })
}

/// The `Path` a cookie takes when the attribute is absent, owned by the
/// caller.
///
/// # Safety
///
/// `target` must either be null or point to `target_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cookie_default_path(target: *const u8, target_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `target` is null or points to `target_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(target, target_len) } {
            Some(target) => Buffer::new(crate::cookies::StoredCookie::default_path(target).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// How many cookies the jar is holding.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_count(jar: Option<&CookieJar>) -> usize {
    crate::ffi::Guard::run(move || match jar {
        Some(jar) => crate::helpers::sync::Lock::on(&jar.entries).len(),
        None => 0,
    })
}

/// How many cookies the jar may hold.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_max_cookies(jar: Option<&CookieJar>) -> u32 {
    crate::ffi::Guard::run(move || jar.map_or(0, |jar| jar.limits.max_cookies))
}

/// How many cookies the jar may hold for one domain.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_max_cookies_per_domain(jar: Option<&CookieJar>) -> u16 {
    crate::ffi::Guard::run(move || jar.map_or(0, |jar| jar.limits.max_cookies_per_domain))
}

/// A stored cookie, as the jar holds it.
///
/// The C half of [`StoredCookie`]. The text points into a buffer the caller
/// owns, filled by [`soyokaze_cookiejar_entry`] and freed with
/// `soyokaze_buffer_free`.
///
/// [`StoredCookie`]: crate::cookies::StoredCookie
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StoredCookie {
    /// The cookie name.
    pub name: Slice,
    /// The cookie value.
    pub value: Slice,
    /// The domain the cookie is sent to.
    pub domain: Slice,
    /// Whether it is sent to that host alone rather than its subdomains too.
    pub host_only: bool,
    /// The path prefix the cookie is sent under.
    pub path: Slice,
    /// Whether it is sent over secure transports only.
    pub secure: bool,
    /// How many seconds until it expires, or `-1` when it lasts the session.
    pub expires_in: f64,
}

/// Reads the cookie at `index` out of the jar.
///
/// The four pieces of text are written into one buffer, handed back through
/// `storage`, which the caller frees with `soyokaze_buffer_free` once it is
/// done with the entry. Returns whether there was a cookie at `index`.
///
/// A null `storage` writes nothing through `out`, since the entry would point
/// into text nobody keeps; the call then only tests for the cookie.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cookiejar_entry(
    jar: Option<&CookieJar>,
    index: usize,
    out: Option<&mut MaybeUninit<StoredCookie>>,
    storage: Option<&mut MaybeUninit<Buffer>>,
) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(jar) = jar else {
            return false;
        };

        let entries = crate::helpers::sync::Lock::on(&jar.entries);

        let Some(entry) = entries.get(index) else {
            return false;
        };

        // With nowhere to keep the text, `out` is left alone: its slices would
        // point into a buffer freed on return.
        let Some(storage) = storage else {
            return true;
        };

        let mut octets = Vec::with_capacity(entry.name.len() + entry.value.len() + entry.domain.len() + entry.path.len());
        let mut spans = Vec::with_capacity(4);

        for part in [&entry.name, &entry.value, &entry.domain, &entry.path] {
            spans.push((octets.len(), part.len()));
            octets.extend_from_slice(part.as_bytes());
        }

        let expires_in = match entry.expires {
            Some(expires) => expires.saturating_duration_since(Instant::now()).as_secs_f64(),
            None => -1.0,
        };

        let buffer = Buffer::new(octets);
        // `wrapping_add` keeps this safe: the offsets lie within the buffer, and
        // an empty buffer's null pointer stays null with every offset zero.
        let view = |(at, len): (usize, usize)| Slice { data: buffer.data.wrapping_add(at), len };

        if let Some(out) = out {
            out.write(StoredCookie {
                name: view(spans[0]),
                value: view(spans[1]),
                domain: view(spans[2]),
                host_only: entry.host_only,
                path: view(spans[3]),
                secure: entry.secure,
                expires_in,
            });
        }

        storage.write(buffer);

        true
    })
}

// The copy of the Public Suffix List built into the library
// (`BundledSuffixes`), which a jar uses by default.

/// Where the built-in list was taken from, borrowed from the library; empty
/// when the library was built without one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_bundled_suffixes_source() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::cookies::BundledSuffixes::SOURCE))
}

/// The date of the built-in copy, borrowed from the library; empty when the
/// library was built without one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_bundled_suffixes_date() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::cookies::BundledSuffixes::DATE))
}

/// The SHA-256 of the built-in copy in lowercase hex, borrowed from the
/// library; empty when the library was built without one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_bundled_suffixes_sha256() -> Slice {
    crate::ffi::Guard::run(move || Slice::text(crate::cookies::BundledSuffixes::SHA256))
}

/// Whether the library was built with the list.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_bundled_suffixes_available() -> bool {
    crate::ffi::Guard::run(move || crate::cookies::BundledSuffixes::AVAILABLE)
}

/// The public suffix of `domain` by the built-in list
/// ([`BundledSuffixes::public_suffix`]), borrowed from `domain` itself: the
/// slice points into the caller's octets and lives as long as they do.
///
/// Absent when `domain` is null or not UTF-8.
///
/// [`BundledSuffixes::public_suffix`]: crate::cookies::BundledSuffixes::public_suffix
///
/// # Safety
///
/// `domain` must either be null or point to `domain_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_bundled_suffixes_public_suffix(domain: *const u8, domain_len: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `domain` is null or points to
        // `domain_len` readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(domain, domain_len) } {
            Some(domain) => Slice::text(crate::cookies::BundledSuffixes::public_suffix(domain)),
            None => Slice::ABSENT,
        }
    })
}

/// Whether `domain` is itself a public suffix by the built-in list.
///
/// `domain` is compared as given: lowercase, no leading or trailing dot.
///
/// # Safety
///
/// `domain` must either be null or point to `domain_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_bundled_suffixes_is_public_suffix(domain: *const u8, domain_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        use crate::cookies::PublicSuffixes;

        // SAFETY: the caller promises `domain` is null or points to
        // `domain_len` readable octets, which outlive this call.
        unsafe { Slice::borrow_text(domain, domain_len) }.is_some_and(|domain| crate::cookies::BundledSuffixes.is_public_suffix(domain))
    })
}
