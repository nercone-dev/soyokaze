//! The HPACK and QPACK Huffman code, from C.
//!
//! One code serves both compression formats, as in
//! [`crate::codecs::huffman`]. The code table itself crosses, symbol by
//! symbol, alongside the whole-string encode and decode and the length either
//! one will produce.

use std::mem::MaybeUninit;

use crate::ffi::{Buffer, Slice};

/// One code word: `length` bits, right-aligned in `code`.
///
/// The C half of [`Symbol`], field for field.
///
/// [`Symbol`]: crate::codecs::huffman::Symbol
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Symbol {
    /// The code word, right-aligned.
    pub code: u32,
    /// How many bits of `code` are meaningful; never more than 30.
    pub length: u8,
}

impl Symbol {
    /// The C half of `symbol`.
    pub fn build(symbol: &crate::codecs::huffman::Symbol) -> Self {
        Self { code: symbol.code, length: symbol.length }
    }
}

/// Why a Huffman string would not decode.
///
/// The C half of [`DecodeError`], with [`DecodeError::Ok`] added for the call
/// that succeeded.
///
/// [`DecodeError`]: crate::codecs::huffman::DecodeError
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// The input decoded.
    Ok = 0,
    /// The encoding does not end on the all-ones padding, or it spells out the
    /// end-of-string code in full.
    InvalidPadding = 1,
    /// The bits do not spell a code word.
    UnknownSymbol = 2,
    /// The input was null.
    Invalid = 3,
}

impl DecodeError {
    /// The error a `soyokaze_huffman_error_t` names, or `None` when it names
    /// none.
    ///
    /// A Rust enum holding a value it has no variant for is undefined
    /// behaviour rather than a value to be matched, so a number arriving from
    /// C is read here before it is taken for one.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::InvalidPadding,
            2 => Self::UnknownSymbol,
            3 => Self::Invalid,
            _ => return None,
        })
    }

    /// The error that stands for `error`.
    pub fn of(error: &crate::codecs::huffman::DecodeError) -> Self {
        match error {
            crate::codecs::huffman::DecodeError::InvalidPadding => Self::InvalidPadding,
            crate::codecs::huffman::DecodeError::UnknownSymbol => Self::UnknownSymbol,
        }
    }

    /// Writes an error through an out parameter, which may be null.
    pub fn report(out: Option<&mut MaybeUninit<DecodeError>>, error: Self) {
        if let Some(out) = out {
            out.write(error);
        }
    }

    /// A fixed description of the error.
    pub fn message(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::InvalidPadding => "huffman padding is not all one-bits",
            Self::UnknownSymbol => "huffman code does not map to a known symbol",
            Self::Invalid => "invalid argument",
        }
    }
}

/// A fixed description of `error`.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_huffman_error_message(error: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(DecodeError::from_code(error).map(|error| error.message()))
    })
}

/// The end-of-string symbol, which never appears in a well-formed encoding.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_huffman_eos() -> u16 {
    crate::ffi::Guard::run(move || {
        crate::codecs::huffman::EOS
    })
}

/// How many symbols the code table holds: 256 octets and the end-of-string.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_huffman_table_len() -> usize {
    crate::ffi::Guard::run(move || {
        crate::codecs::huffman::TABLE.len()
    })
}

/// The code word for `index`, which runs up to and including
/// [`soyokaze_huffman_eos`].
///
/// An index past the end reads as a zero-length code word.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_huffman_symbol(index: usize) -> Symbol {
    crate::ffi::Guard::run(move || {
        match crate::codecs::huffman::Huffman::table().get(index) {
            Some(symbol) => Symbol::build(symbol),
            None => Symbol { code: 0, length: 0 },
        }
    })
}

/// How many octets encoding this input will produce, padding included.
///
/// A null `data` measures the empty input.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_huffman_encoded_len(data: *const u8, data_len: usize) -> usize {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        crate::codecs::huffman::Huffman::encoded_len(unsafe { Slice::borrow(data, data_len) }.unwrap_or_default())
    })
}

/// Huffman-encodes octets, owned by the caller.
///
/// A null `data` encodes nothing and comes back empty.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_huffman_encode(data: *const u8, data_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow(data, data_len) } {
            Some(data) => Buffer::new(crate::codecs::huffman::Huffman::encode(data).to_vec()),
            None => Buffer::EMPTY,
        }
    })
}

/// Huffman-decodes octets through `out`, returning whether they decoded.
///
/// Refused when the input is null or is not a valid Huffman sequence — a
/// truncated symbol, or padding done wrong. What went wrong is written through
/// `error`, which may be null.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out` and `error` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_huffman_decode(data: *const u8, data_len: usize, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<DecodeError>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            DecodeError::report(error, DecodeError::Invalid);
            return false;
        };

        match crate::codecs::huffman::Huffman::decode(data) {
            Ok(octets) => {
                if let Some(out) = out {
                    out.write(Buffer::new(octets.to_vec()));
                }

                DecodeError::report(error, DecodeError::Ok);
                true
            }
            Err(failure) => {
                DecodeError::report(error, DecodeError::of(&failure));
                false
            }
        }
    })
}
