//! Punycode, from C.
//!
//! The C half of [`crate::codecs::punycode`]: the encoding IDNA writes a
//! non-ASCII host label in after its `xn--` prefix.

use std::mem::MaybeUninit;

use crate::codecs::punycode::Punycode;
use crate::ffi::{Buffer, Slice};

/// Encodes a label (RFC 3492 §6.3), without the `xn--` prefix, into `out`,
/// owned by the caller: [`Punycode::encode`]. False, with nothing written,
/// when `input` is null or not UTF-8, or a count overflows (RFC 3492 §6.4).
///
/// # Safety
///
/// `input` must either be null or point to `input_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_punycode_encode(input: *const u8, input_len: usize, out: Option<&mut MaybeUninit<Buffer>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `input` is null or points to `input_len`
        // readable octets, which outlive this call.
        let Some(encoded) = unsafe { Slice::borrow_text(input, input_len) }.and_then(Punycode::encode) else {
            return false;
        };

        if let Some(out) = out {
            out.write(Buffer::new(encoded.into_bytes()));
        }
        true
    })
}

/// The basic code point for a digit value, lowercase (RFC 3492 §5):
/// [`Punycode::digit`]. Zero for a value past 35, which has none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_punycode_digit(value: u32) -> u8 {
    crate::ffi::Guard::run(move || {
        if value < Punycode::BASE { Punycode::digit(value) as u8 } else { 0 }
    })
}
