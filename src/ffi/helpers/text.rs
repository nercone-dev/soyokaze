//! The compact string the crate holds field names and values in, from C.
//!
//! [`Text`] stores a short string inside itself and a long one behind a
//! pointer, as [`crate::helpers::text`] does. A C caller rarely needs one —
//! text goes in as a pointer and a length everywhere else — but the crate's own
//! surface is written in terms of it, so it crosses whole: every constructor
//! and every reader.

use crate::ffi::{Buffer, Slice};

pub use crate::helpers::text::Text;

/// How many octets fit inside a [`Text`] before it allocates.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_inline() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::text::INLINE
    })
}

/// Builds an empty [`Text`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_new() -> *mut Text {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Text::new()))
    })
}

/// Builds a [`Text`] from octets, or null when they are not UTF-8.
///
/// A null `data` builds an empty one.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_text_from_utf8(data: *const u8, data_len: usize) -> *mut Text {
    crate::ffi::Guard::run(move || {
        if data.is_null() {
            return soyokaze_text_new();
        }

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(data, data_len) } {
            Some(text) => Box::into_raw(Box::new(Text::from_str(text))),
            None => std::ptr::null_mut(),
        }
    })
}

/// Builds a [`Text`] from octets, replacing whatever is not UTF-8.
///
/// # Safety
///
/// As [`soyokaze_text_from_utf8`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_text_from_utf8_lossy(data: *const u8, data_len: usize) -> *mut Text {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Box::into_raw(Box::new(Text::from_utf8_lossy(data)))
    })
}

/// As [`soyokaze_text_from_utf8_lossy`], with the ASCII letters lowercased.
///
/// # Safety
///
/// As [`soyokaze_text_from_utf8`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_text_from_ascii_lowercase(data: *const u8, data_len: usize) -> *mut Text {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Box::into_raw(Box::new(Text::from_ascii_lowercase(data)))
    })
}

/// Releases a [`Text`].
///
/// # Safety
///
/// `text` must come from one of the constructors here and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_text_free(text: *mut Text) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `text` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(text) }
    })
}

/// The octets, borrowed from `text` and valid until it is freed or modified.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_bytes(text: Option<&Text>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(text.map(|text| text.as_str()))
    })
}

/// How many octets there are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_len(text: Option<&Text>) -> usize {
    crate::ffi::Guard::run(move || {
        text.map_or(0, |text| text.len())
    })
}

/// Whether there are no octets at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_is_empty(text: Option<&Text>) -> bool {
    crate::ffi::Guard::run(move || {
        text.is_none_or(|text| text.is_empty())
    })
}

/// Whether the octets sit inside the handle rather than behind a pointer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_is_inline(text: Option<&Text>) -> bool {
    crate::ffi::Guard::run(move || {
        text.is_some_and(|text| text.is_inline())
    })
}

/// Lowercases the ASCII octets in place, returning whether there was a handle.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_make_ascii_lowercase(text: Option<&mut Text>) -> bool {
    crate::ffi::Guard::run(move || {
        match text {
            Some(text) => {
                text.make_ascii_lowercase();
                true
            }
            None => false,
        }
    })
}

/// Takes the octets out and releases the handle, owned by the caller.
///
/// Consumes `text`, which must not be freed afterwards.
///
/// # Safety
///
/// `text` must come from one of the constructors here and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_text_into_bytes(text: *mut Text) -> Buffer {
    crate::ffi::Guard::run(move || {
        if text.is_null() {
            return Buffer::EMPTY;
        }

        // SAFETY: `text` is not null, and the caller promises it is a live handle
        // from `Box::into_raw`, which it hands over here.
        Buffer::new(unsafe { Box::from_raw(text) }.into_bytes())
    })
}

/// Whether two handles hold the same octets.
///
/// Two null handles compare equal, and a null one differs from any other.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_equals(text: Option<&Text>, other: Option<&Text>) -> bool {
    crate::ffi::Guard::run(move || {
        match (text, other) {
            (Some(text), Some(other)) => text == other,
            (None, None) => true,
            _ => false,
        }
    })
}

/// How `text` orders against `other`: negative, zero or positive.
///
/// A null handle sorts before any other.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_text_compare(text: Option<&Text>, other: Option<&Text>) -> i32 {
    crate::ffi::Guard::run(move || {
        match text.cmp(&other) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }
    })
}
