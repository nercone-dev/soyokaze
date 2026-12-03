//! The byte string the crate holds field values in, from C.
//!
//! [`Octets`] stores a short run of octets inside itself and a long one behind
//! a pointer, as [`crate::helpers::octets`] does, and holds any octets at all.
//! A C caller rarely needs one — a value goes in as a pointer and a length
//! everywhere else — but the crate's own surface is written in terms of it, so
//! it crosses whole: every constructor and every reader.

use crate::ffi::{Buffer, Slice};

pub use crate::helpers::octets::Octets;

/// How many octets fit inside an [`Octets`] before it allocates.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_inline() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::octets::INLINE
    })
}

/// Builds an empty [`Octets`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_new() -> *mut Octets {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Octets::new()))
    })
}

/// Builds an [`Octets`] holding a copy of `data`, whatever the octets are.
///
/// A null `data` builds an empty one.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_octets_from_slice(data: *const u8, data_len: usize) -> *mut Octets {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Box::into_raw(Box::new(Octets::from_slice(data)))
    })
}

/// Releases an [`Octets`].
///
/// # Safety
///
/// `octets` must come from one of the constructors here and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_octets_free(octets: *mut Octets) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `octets` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(octets) }
    })
}

/// The octets, borrowed from `octets` and valid until it is freed or modified.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_bytes(octets: Option<&Octets>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(octets.map(Octets::as_bytes))
    })
}

/// The octets when they are UTF-8, borrowed as [`soyokaze_octets_bytes`]
/// lends them; absent when they are not, or when `octets` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_to_str(octets: Option<&Octets>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(octets.and_then(Octets::to_str))
    })
}

/// How many octets there are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_len(octets: Option<&Octets>) -> usize {
    crate::ffi::Guard::run(move || {
        octets.map_or(0, Octets::len)
    })
}

/// Whether there are no octets at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_is_empty(octets: Option<&Octets>) -> bool {
    crate::ffi::Guard::run(move || {
        octets.is_none_or(Octets::is_empty)
    })
}

/// Whether the octets sit inside the handle rather than behind a pointer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_is_inline(octets: Option<&Octets>) -> bool {
    crate::ffi::Guard::run(move || {
        octets.is_some_and(Octets::is_inline)
    })
}

/// Lowercases the ASCII octets in place, returning whether there was a
/// handle.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_make_ascii_lowercase(octets: Option<&mut Octets>) -> bool {
    crate::ffi::Guard::run(move || {
        match octets {
            Some(octets) => {
                octets.make_ascii_lowercase();
                true
            }
            None => false,
        }
    })
}

/// Takes the octets out and releases the handle, owned by the caller.
///
/// Consumes `octets`, which must not be freed afterwards.
///
/// # Safety
///
/// `octets` must come from one of the constructors here and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_octets_into_vec(octets: *mut Octets) -> Buffer {
    crate::ffi::Guard::run(move || {
        if octets.is_null() {
            return Buffer::EMPTY;
        }

        // SAFETY: `octets` is not null, and the caller promises it is a live
        // handle from `Box::into_raw`, which it hands over here.
        Buffer::new(unsafe { Box::from_raw(octets) }.into_vec())
    })
}

/// Whether two handles hold the same octets.
///
/// Two null handles compare equal, and a null one differs from any other.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_equals(octets: Option<&Octets>, other: Option<&Octets>) -> bool {
    crate::ffi::Guard::run(move || {
        match (octets, other) {
            (Some(octets), Some(other)) => octets == other,
            (None, None) => true,
            _ => false,
        }
    })
}

/// How `octets` orders against `other`, octet by octet: negative, zero or
/// positive.
///
/// A null handle sorts before any other.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_octets_compare(octets: Option<&Octets>, other: Option<&Octets>) -> i32 {
    crate::ffi::Guard::run(move || {
        match octets.cmp(&other) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }
    })
}
