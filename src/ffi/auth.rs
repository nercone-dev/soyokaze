//! HTTP authentication, from C.
//!
//! The same pieces as [`crate::auth`]: a [`Challenge`] read from a
//! `WWW-Authenticate` or `Proxy-Authenticate` value, the [`Credentials`] that
//! answer one, and a [`Digest`] challenge read and answered. A field value
//! is read into a [`Challenges`] list, whose entries are copied out as
//! challenges of their own, so a challenge outlives the list it came from.
//!
//! [`DigestAlgorithm`] crosses as its number (`soyokaze_digest_algorithm_t`),
//! converted with [`DigestAlgorithm::from_code`]; a number that names no
//! algorithm is refused.

use std::mem::MaybeUninit;

use crate::auth::{Challenge, Credentials, Digest, DigestAlgorithm};
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};

/// The challenges of one `WWW-Authenticate` or `Proxy-Authenticate` value,
/// as [`Challenge::parse_all`] reads them.
pub struct Challenges(pub Vec<Challenge>);

impl DigestAlgorithm {
    /// The algorithm a wire code names, or `None` when it names none.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::MD5,
            1 => Self::MD5Sess,
            2 => Self::SHA256,
            3 => Self::SHA256Sess,
            _ => return None,
        })
    }

    /// The wire code of the algorithm, which [`DigestAlgorithm::from_code`]
    /// reads back.
    pub fn code(self) -> i32 {
        match self {
            Self::MD5 => 0,
            Self::MD5Sess => 1,
            Self::SHA256 => 2,
            Self::SHA256Sess => 3,
        }
    }
}

/// The most challenges one field value is read into.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_max_challenges() -> usize {
    crate::ffi::Guard::run(move || {
        Challenge::MAX_CHALLENGES
    })
}

/// The most parameters one challenge may carry.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_max_params() -> usize {
    crate::ffi::Guard::run(move || {
        Challenge::MAX_PARAMS
    })
}

/// Reads every challenge in a `WWW-Authenticate` or `Proxy-Authenticate`
/// field value, as [`Challenge::parse_all`] does: malformed challenges are
/// left out, so reading never fails.
///
/// Returns null only when `value` is null or not UTF-8.
///
/// # Safety
///
/// `value` must either be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenges_parse(value: *const u8, value_len: usize) -> *mut Challenges {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to `value_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(value, value_len) } {
            Some(value) => Box::into_raw(Box::new(Challenges(Challenge::parse_all(value)))),
            None => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`Challenges`] list. The challenges copied out of it stay.
///
/// # Safety
///
/// `list` must come from [`soyokaze_challenges_parse`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenges_free(list: *mut Challenges) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `list` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(list) }
    })
}

/// How many challenges the list holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenges_count(list: Option<&Challenges>) -> usize {
    crate::ffi::Guard::run(move || {
        list.map_or(0, |list| list.0.len())
    })
}

/// A copy of the challenge at `index`, owned by the caller and freed with
/// [`soyokaze_challenge_free`], or null past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenges_get(list: Option<&Challenges>, index: usize) -> *mut Challenge {
    crate::ffi::Guard::run(move || {
        match list.and_then(|list| list.0.get(index)) {
            Some(challenge) => Box::into_raw(Box::new(challenge.clone())),
            None => std::ptr::null_mut(),
        }
    })
}

/// Builds a challenge of `scheme` with no parameters, carrying `token68`
/// unless it is null.
///
/// The scheme is kept as given: [`soyokaze_challenges_parse`] lowercases
/// the schemes it reads, and [`soyokaze_digest_from_challenge`] knows a
/// Digest challenge by the scheme `digest`. Returns null when `scheme` is
/// null, or either is not UTF-8.
///
/// # Safety
///
/// `scheme` and `token68` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenge_new(scheme: *const u8, scheme_len: usize, token68: *const u8, token68_len: usize) -> *mut Challenge {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `scheme` is null or points to
        // `scheme_len` readable octets, which outlive this call.
        let Some(scheme) = (unsafe { Slice::borrow_text(scheme, scheme_len) }) else {
            return std::ptr::null_mut();
        };

        let token68 = if token68.is_null() {
            None
        } else {
            // SAFETY: the caller promises `token68` is null or points to
            // `token68_len` readable octets, which outlive this call.
            match unsafe { Slice::borrow_text(token68, token68_len) } {
                Some(token68) => Some(token68.to_owned()),
                None => return std::ptr::null_mut(),
            }
        };

        Box::into_raw(Box::new(Challenge { scheme: scheme.to_owned(), token68, params: Vec::new() }))
    })
}

/// Releases a [`Challenge`].
///
/// # Safety
///
/// `challenge` must come from [`soyokaze_challenges_get`] or
/// [`soyokaze_challenge_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenge_free(challenge: *mut Challenge) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `challenge` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(challenge) }
    })
}

/// Adds the parameter `name` with `value` at the end, as given: nothing is
/// lowercased or checked, as pushing onto [`Challenge::params`] does not.
///
/// Returns false when an argument is null or not UTF-8.
///
/// # Safety
///
/// `challenge` must either be null or be a handle that has not been freed,
/// and `name` and `value` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenge_append_param(challenge: Option<&mut Challenge>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(challenge), Some(name), Some(value)) = (challenge, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow_text(value, value_len) }) else {
            return false;
        };

        challenge.params.push((name.to_owned(), value.to_owned()));
        true
    })
}

/// The authentication scheme, borrowed from `challenge`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_scheme(challenge: Option<&Challenge>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(challenge.map(|challenge| challenge.scheme.as_str()))
    })
}

/// The `token68` the challenge carries, borrowed from `challenge`, or absent
/// when it carries parameters instead.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_token68(challenge: Option<&Challenge>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(challenge.and_then(|challenge| challenge.token68.as_deref()))
    })
}

/// How many parameters the challenge carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_param_count(challenge: Option<&Challenge>) -> usize {
    crate::ffi::Guard::run(move || {
        challenge.map_or(0, |challenge| challenge.params.len())
    })
}

/// The name of the parameter at `index`, borrowed from `challenge`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_param_name(challenge: Option<&Challenge>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(challenge.and_then(|challenge| challenge.params.get(index)).map(|(name, _)| name.as_str()))
    })
}

/// The value of the parameter at `index`, borrowed from `challenge`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_challenge_param_value(challenge: Option<&Challenge>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(challenge.and_then(|challenge| challenge.params.get(index)).map(|(_, value)| value.as_str()))
    })
}

/// The value of the parameter `name`, compared case-insensitively, borrowed
/// from `challenge`; absent when there is none.
///
/// # Safety
///
/// `challenge` must either be null or be a handle that has not been freed,
/// and `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenge_param(challenge: Option<&Challenge>, name: *const u8, name_len: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        let (Some(challenge), Some(name)) = (challenge, unsafe { Slice::borrow_text(name, name_len) }) else {
            return Slice::ABSENT;
        };

        Slice::maybe(challenge.param(name))
    })
}

/// Picks the challenge this library answers most strongly among `count`
/// challenges, as [`Challenge::preferred`] does, writing its index through
/// `index`.
///
/// Returns false when none can be answered, and when an entry of the array
/// is null.
///
/// # Safety
///
/// `challenges` must either be null or point to `count` readable pointers,
/// each null or a challenge handle that has not been freed, and `index` must
/// either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_challenge_preferred(challenges: *const *const Challenge, count: usize, index: Option<&mut MaybeUninit<usize>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `challenges` is null or points to `count`
        // readable pointers that outlive this call; a pointer is valid for
        // every bit pattern.
        let pointers = unsafe { crate::ffi::Slice::array(challenges, count) };

        let mut held = Vec::with_capacity(pointers.len());
        for &pointer in pointers {
            // SAFETY: the caller promises each entry is null or a live
            // challenge handle, which is only read for this call.
            let Some(challenge) = (unsafe { pointer.as_ref() }) else {
                return false;
            };
            held.push(challenge.clone());
        }

        let Some(preferred) = Challenge::preferred(&held) else {
            return false;
        };

        // `preferred` hands back one of `held`'s own elements, so its place
        // in the vector is its place in the caller's array.
        let Some(position) = held.iter().position(|challenge| std::ptr::eq(challenge, preferred)) else {
            return false;
        };

        if let Some(index) = index {
            index.write(position);
        }

        true
    })
}

/// Builds [`Credentials`] of `username` and `password`.
///
/// Returns null when an argument is null or not UTF-8.
///
/// # Safety
///
/// `username` and `password` must either be null or point to their stated
/// number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_credentials_new(username: *const u8, username_len: usize, password: *const u8, password_len: usize) -> *mut Credentials {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `username` is null or points to
        // `username_len` readable octets; `password` is null or points to
        // `password_len` readable octets; all of which outlive this call.
        let (Some(username), Some(password)) = (unsafe { Slice::borrow_text(username, username_len) }, unsafe { Slice::borrow_text(password, password_len) }) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(Credentials::new(username, password)))
    })
}

/// Releases [`Credentials`].
///
/// # Safety
///
/// `credentials` must come from [`soyokaze_credentials_new`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_credentials_free(credentials: *mut Credentials) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `credentials` is null or a live handle
        // from `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(credentials) }
    })
}

/// The user name, borrowed from `credentials`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_credentials_username(credentials: Option<&Credentials>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(credentials.map(|credentials| credentials.username.as_str()))
    })
}

/// The password, borrowed from `credentials`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_credentials_password(credentials: Option<&Credentials>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(credentials.map(|credentials| credentials.password.as_str()))
    })
}

/// The whole `Authorization` value for the Basic scheme, owned by the
/// caller, as [`Credentials::basic`] writes it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_credentials_basic(credentials: Option<&Credentials>, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(credentials), Some(out)) = (credentials, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, credentials.basic().map(|value| Buffer::new(value.into_bytes())))
    })
}

/// The algorithm an `algorithm` parameter names, compared
/// case-insensitively, or `-1` when it names none this library supports.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_digest_algorithm_parse(name: *const u8, name_len: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(name, name_len) }.and_then(DigestAlgorithm::parse) {
            Some(algorithm) => algorithm.code(),
            None => -1,
        }
    })
}

/// The name an algorithm is written as, borrowed from the library; absent
/// for a number that names none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_algorithm_name(algorithm: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(DigestAlgorithm::from_code(algorithm).map(DigestAlgorithm::name))
    })
}

/// Whether the algorithm is a session variant; false for a number that
/// names none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_algorithm_is_session(algorithm: i32) -> bool {
    crate::ffi::Guard::run(move || {
        DigestAlgorithm::from_code(algorithm).is_some_and(DigestAlgorithm::is_session)
    })
}

/// How strong the algorithm's hash is, higher being stronger; zero for a
/// number that names none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_algorithm_strength(algorithm: i32) -> u8 {
    crate::ffi::Guard::run(move || {
        DigestAlgorithm::from_code(algorithm).map_or(0, DigestAlgorithm::strength)
    })
}

/// `H(data)` in lowercase hex, where `data` is the `count` parts joined by
/// colons ([`DigestAlgorithm::digest`]), owned by the caller.
///
/// Empty with a null pointer for a number that names no algorithm, or a
/// part that is absent.
///
/// # Safety
///
/// `parts` must either be null or point to `count` readable slices, each
/// pointing to its stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_digest_algorithm_digest(algorithm: i32, parts: *const Slice, count: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(algorithm) = DigestAlgorithm::from_code(algorithm) else {
            return Buffer::EMPTY;
        };

        // SAFETY: the caller promises `parts` is null or points to `count`
        // readable slices that outlive this call.
        let slices = unsafe { Slice::array(parts, count) };

        let mut borrowed: Vec<&[u8]> = Vec::with_capacity(slices.len());
        for slice in slices {
            // SAFETY: the caller promises each slice points to its stated
            // number of readable octets, which outlive this call.
            let Some(part) = (unsafe { Slice::borrow(slice.data, slice.len) }) else {
                return Buffer::EMPTY;
            };
            borrowed.push(part);
        }

        Buffer::new(algorithm.digest(&borrowed).into_bytes())
    })
}

/// How many random octets [`soyokaze_digest_cnonce`] draws.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_cnonce_size() -> usize {
    crate::ffi::Guard::run(move || {
        Digest::CNONCE_SIZE
    })
}

/// A fresh client nonce in lowercase hex, owned by the caller
/// ([`Digest::cnonce`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_cnonce(out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, Digest::cnonce().map(|cnonce| Buffer::new(cnonce.into_bytes())))
    })
}

/// Reads a Digest challenge ([`Digest::from_challenge`]), handing back a
/// [`Digest`] the caller frees with [`soyokaze_digest_free`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_from_challenge(challenge: Option<&Challenge>, out: Option<&mut MaybeUninit<*mut Digest>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(challenge), Some(out)) = (challenge, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, Digest::from_challenge(challenge).map(|digest| Box::into_raw(Box::new(digest))))
    })
}

/// Releases a [`Digest`].
///
/// # Safety
///
/// `digest` must come from [`soyokaze_digest_from_challenge`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_digest_free(digest: *mut Digest) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `digest` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(digest) }
    })
}

/// The protection space, borrowed from `digest`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_realm(digest: Option<&Digest>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(digest.map(|digest| digest.realm.as_str()))
    })
}

/// The server's nonce, borrowed from `digest`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_nonce(digest: Option<&Digest>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(digest.map(|digest| digest.nonce.as_str()))
    })
}

/// The `opaque` value, borrowed from `digest`, or absent when the server
/// sent none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_opaque(digest: Option<&Digest>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(digest.and_then(|digest| digest.opaque.as_deref()))
    })
}

/// The `charset` the server named, borrowed from `digest`, or absent.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_charset(digest: Option<&Digest>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(digest.and_then(|digest| digest.charset.as_deref()))
    })
}

/// The hash algorithm, or `-1` for a null `digest`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_algorithm(digest: Option<&Digest>) -> i32 {
    crate::ffi::Guard::run(move || {
        digest.map_or(-1, |digest| digest.algorithm.code())
    })
}

/// How many `qop` values the server offered; zero when it offered none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_qop_count(digest: Option<&Digest>) -> usize {
    crate::ffi::Guard::run(move || {
        digest.map_or(0, |digest| digest.qop.len())
    })
}

/// The `qop` value at `index`, lowercased, borrowed from `digest`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_qop(digest: Option<&Digest>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(digest.and_then(|digest| digest.qop.get(index)).map(String::as_str))
    })
}

/// Whether the server asks for the user name to be hashed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_userhash(digest: Option<&Digest>) -> bool {
    crate::ffi::Guard::run(move || {
        digest.is_some_and(|digest| digest.userhash)
    })
}

/// Whether the server says the previous nonce was stale.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_digest_stale(digest: Option<&Digest>) -> bool {
    crate::ffi::Guard::run(move || {
        digest.is_some_and(|digest| digest.stale)
    })
}

/// The whole `Authorization` value answering the challenge for a request of
/// `method` to `uri`, owned by the caller ([`Digest::authorization`]).
///
/// `nc` counts the requests sent with this nonce, starting at 1, and
/// `cnonce` comes from [`soyokaze_digest_cnonce`]; both are used only when
/// the server offered `qop`. A null `cnonce` is the empty one.
///
/// # Safety
///
/// `digest` and `credentials` must either be null or be handles that have
/// not been freed, and `method`, `uri` and `cnonce` must either be null or
/// point to their stated number of readable octets.
// Every input of `Digest::authorization` crosses as a pointer and a length,
// as everywhere in the ABI; bundling them into a struct for this one call
// would be a shape no other call has.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_digest_authorization(
    digest: Option<&Digest>,
    credentials: Option<&Credentials>,
    method: *const u8,
    method_len: usize,
    uri: *const u8,
    uri_len: usize,
    nc: u32,
    cnonce: *const u8,
    cnonce_len: usize,
    out: Option<&mut MaybeUninit<Buffer>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(digest), Some(credentials), Some(out)) = (digest, credentials, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `method` is null or points to
        // `method_len` readable octets; `uri` is null or points to `uri_len`
        // readable octets; all of which outlive this call.
        let (Some(method), Some(uri)) = (unsafe { Slice::borrow_text(method, method_len) }, unsafe { Slice::borrow_text(uri, uri_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let cnonce = if cnonce.is_null() {
            ""
        } else {
            // SAFETY: the caller promises `cnonce` is null or points to
            // `cnonce_len` readable octets, which outlive this call.
            match unsafe { Slice::borrow_text(cnonce, cnonce_len) } {
                Some(cnonce) => cnonce,
                None => return ErrorHandle::refuse(error, Status::Invalid),
            }
        };

        ErrorHandle::complete(out, error, digest.authorization(credentials, method, uri, nc, cnonce).map(|value| Buffer::new(value.into_bytes())))
    })
}
