//! Percent-encoding and `application/x-www-form-urlencoded`, from C.
//!
//! The C half of [`crate::codecs::percent`]: [`Percent`]'s triplets either
//! way, and [`Form`]'s names and values, whole lists and query extension.
//!
//! [`Percent`]: crate::codecs::percent::Percent
//! [`Form`]: crate::codecs::percent::Form

use crate::codecs::percent::{Form, Percent};
use crate::ffi::{Buffer, Slice};

/// Decides whether an octet is left as it is by [`soyokaze_percent_encode`];
/// called with whatever `context` the caller passed.
pub type Keep = extern "C" fn(context: *mut std::ffi::c_void, octet: u8) -> bool;

/// The value of one hexadecimal digit, or `-1` for anything else:
/// [`Percent::hex_value`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_percent_hex_value(digit: u8) -> i32 {
    crate::ffi::Guard::run(move || {
        Percent::hex_value(digit).map_or(-1, i32::from)
    })
}

/// Whether the `application/x-www-form-urlencoded` encode set leaves an octet
/// as it is: [`Percent::form_safe`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_percent_form_safe(octet: u8) -> bool {
    crate::ffi::Guard::run(move || {
        Percent::form_safe(octet)
    })
}

/// Decodes every `%XX` triplet: [`Percent::decode`]. Never fails; a null
/// `input` decodes as empty. The octets are owned by the caller.
///
/// # Safety
///
/// `input` must either be null or point to `input_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_percent_decode(input: *const u8, input_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `input` is null or points to `input_len`
        // readable octets, which outlive this call.
        Buffer::new(Percent::decode(unsafe { Slice::borrow(input, input_len) }.unwrap_or_default()))
    })
}

/// Encodes every octet `keep` does not accept as a `%XX` triplet:
/// [`Percent::encode`]. A null `keep` accepts nothing, so every octet is
/// encoded; an octet of 0x80 or above always is. The text is owned by the
/// caller.
///
/// # Safety
///
/// `input` must either be null or point to `input_len` readable octets, and
/// `keep`, if not null, must be safe to call with `context` from this thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_percent_encode(input: *const u8, input_len: usize, keep: Option<Keep>, context: *mut std::ffi::c_void) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `input` is null or points to `input_len`
        // readable octets, which outlive this call.
        let input = unsafe { Slice::borrow(input, input_len) }.unwrap_or_default();
        let encoded = Percent::encode(input, |octet| keep.is_some_and(|keep| keep(context, octet)));
        Buffer::new(encoded.into_bytes())
    })
}

/// One name or value, `+` read as a space and then percent-decoded:
/// [`Form::decode_part`]. Empty for a null `part` or one that is not UTF-8.
///
/// # Safety
///
/// `part` must either be null or point to `part_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_decode_part(part: *const u8, part_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `part` is null or points to `part_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(part, part_len) } {
            Some(part) => Buffer::new(Form::decode_part(part).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// One name or value, percent-encoded with a space written as `+`:
/// [`Form::encode_part`]. Empty for a null `part` or one that is not UTF-8.
///
/// # Safety
///
/// `part` must either be null or point to `part_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_encode_part(part: *const u8, part_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `part` is null or points to `part_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(part, part_len) } {
            Some(part) => Buffer::new(Form::encode_part(part).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// The pairs `names` and `values` hold, side by side, as text; `None` when
/// any entry is null or not UTF-8.
///
/// # Safety
///
/// `names` and `values` must either be null or point to `count` slices each,
/// every one null or pointing to its stated number of readable octets.
unsafe fn pairs<'a>(names: *const Slice, values: *const Slice, count: usize) -> Option<Vec<(&'a str, &'a str)>> {
    // SAFETY: the caller promises both arrays are null or `count` long.
    let (names, values) = unsafe { (Slice::array(names, count), Slice::array(values, count)) };
    if names.len() != values.len() {
        return None;
    }

    names
        .iter()
        .zip(values)
        // SAFETY: the caller promises every slice is null or points to its
        // stated number of readable octets.
        .map(|(name, value)| Some((unsafe { Slice::borrow_text(name.data, name.len) }?, unsafe { Slice::borrow_text(value.data, value.len) }?)))
        .collect()
}

/// Writes `count` name and value pairs out, in order: [`Form::build`]. Empty
/// when an entry is null or not UTF-8, or only one of the arrays is given.
///
/// # Safety
///
/// `names` and `values` must either be null or point to `count` slices each,
/// every one null or pointing to its stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_build(names: *const Slice, values: *const Slice, count: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: as this function's own contract.
        match unsafe { pairs(names, values, count) } {
            Some(pairs) => Buffer::new(Form::build(&pairs).into_bytes()),
            None => Buffer::EMPTY,
        }
    })
}

/// `target` with `count` pairs added to the end of its query:
/// [`Form::extend`]. Empty when `target` or an entry is null or not UTF-8.
///
/// # Safety
///
/// `target` must either be null or point to `target_len` readable octets,
/// and `names` and `values` as for [`soyokaze_form_build`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_extend(target: *const u8, target_len: usize, names: *const Slice, values: *const Slice, count: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: as this function's own contract.
        match (unsafe { Slice::borrow_text(target, target_len) }, unsafe { pairs(names, values, count) }) {
            (Some(target), Some(pairs)) => Buffer::new(Form::extend(target, &pairs).into_bytes()),
            _ => Buffer::EMPTY,
        }
    })
}
