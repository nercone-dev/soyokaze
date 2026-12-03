//! The field vocabulary HPACK and QPACK share, from C.
//!
//! [`Field`] carries one name and value pair in, and [`Fields`] carries a
//! decoded block back out. Both compression formats cross the boundary with
//! these, the way [`crate::codecs::hpack`] and [`crate::codecs::qpack`]
//! share [`crate::codecs::fields`].
//!
//! The wire primitives the two formats are built out of cross as well: the
//! prefixed integer, the string literal either format writes a name or a value
//! as, and the reverse index a static table is looked up through.

use std::mem::MaybeUninit;

use crate::ffi::{Buffer, Slice};
use crate::codecs::fields::{HeaderField, StaticIndex};

/// Why a wire primitive would not decode.
///
/// The C half of [`Error`], with [`Error::Ok`] added for the call that
/// succeeded and the Huffman failure flattened into the two ways it happens.
///
/// [`Error`]: crate::codecs::fields::Error
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The primitive decoded.
    Ok = 0,
    /// An integer would not fit in 64 bits.
    IntegerOverflow = 1,
    /// A representation runs past the end of the input.
    Incomplete = 2,
    /// A Huffman string does not end on the all-ones padding.
    HuffmanInvalidPadding = 3,
    /// A Huffman string spells bits that are not a code word.
    HuffmanUnknownSymbol = 4,
    /// An argument was null where it may not be, or a prefix width no
    /// representation uses.
    Invalid = 5,
    /// A field name is not UTF-8.
    Name = 6,
}

impl Error {
    /// The error a `soyokaze_fields_error_t` names, or `None` when it names
    /// none.
    ///
    /// As [`crate::ffi::codecs::huffman::DecodeError::from_code`].
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::IntegerOverflow,
            2 => Self::Incomplete,
            3 => Self::HuffmanInvalidPadding,
            4 => Self::HuffmanUnknownSymbol,
            5 => Self::Invalid,
            6 => Self::Name,
            _ => return None,
        })
    }

    /// The error that stands for `error`.
    pub fn of(error: &crate::codecs::fields::Error) -> Self {
        match error {
            crate::codecs::fields::Error::IntegerOverflow => Self::IntegerOverflow,
            crate::codecs::fields::Error::Incomplete => Self::Incomplete,
            crate::codecs::fields::Error::Huffman(crate::codecs::huffman::DecodeError::InvalidPadding) => Self::HuffmanInvalidPadding,
            crate::codecs::fields::Error::Huffman(crate::codecs::huffman::DecodeError::UnknownSymbol) => Self::HuffmanUnknownSymbol,
            crate::codecs::fields::Error::Name => Self::Name,
        }
    }

    /// Writes an error through an out parameter, which may be null.
    pub fn report(out: Option<&mut MaybeUninit<Error>>, error: Self) {
        if let Some(out) = out {
            out.write(error);
        }
    }

    /// A fixed description of the error.
    pub fn message(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::IntegerOverflow => "integer representation overflowed",
            Self::Incomplete => "representation ends before the input does",
            Self::HuffmanInvalidPadding => "huffman padding is not all one-bits",
            Self::HuffmanUnknownSymbol => "huffman code does not map to a known symbol",
            Self::Invalid => "invalid argument",
            Self::Name => "field name is not UTF-8",
        }
    }
}

/// A fixed description of `error`.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_error_message(error: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(Error::from_code(error).map(|error| error.message()))
    })
}

/// One field going in: a name and a value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Field {
    /// The field name.
    pub name: Slice,
    /// The field value.
    pub value: Slice,
}

impl Field {
    /// Reads `count` fields out of a C array.
    ///
    /// A null array is empty, as [`Slice::array`] reads every array. `None`
    /// when any name or value is null, or a name is not UTF-8; values are taken
    /// as any octets.
    ///
    /// # Safety
    ///
    /// `fields` must either be null or point to `count` readable [`Field`]
    /// values whose own pointers are valid.
    pub unsafe fn parse_all(fields: *const Field, count: usize) -> Option<Vec<HeaderField>> {
        // SAFETY: passed on from this function's own contract.
        let fields = unsafe { Slice::array(fields, count) };

        fields
            .iter()
            .map(|field| {
                // SAFETY: each field's name and value point to their stated
                // number of readable octets, as the caller promises.
                let (name, value) = unsafe { (Slice::borrow_text(field.name.data, field.name.len)?, Slice::borrow(field.value.data, field.value.len)?) };
                Some(HeaderField::new(name, value))
            })
            .collect()
    }
}

/// How many octets a field is charged beyond its name and value.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_field_overhead() -> usize {
    crate::ffi::Guard::run(move || {
        HeaderField::OVERHEAD
    })
}

/// How many field names are treated as sensitive.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_field_sensitive_count() -> usize {
    crate::ffi::Guard::run(move || {
        HeaderField::SENSITIVE.len()
    })
}

/// The sensitive field name at `index`, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_field_sensitive_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(HeaderField::SENSITIVE.get(index).copied())
    })
}

/// What a field costs the dynamic table: its octets plus the overhead.
///
/// # Safety
///
/// `name` and `value` must either be null or point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_field_size(name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> usize {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(name), Some(value)) = (unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return 0;
        };

        HeaderField::new(name, value).size()
    })
}

/// Whether a field carries a credential and must never be indexed.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_field_is_sensitive(name: *const u8, name_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        let Some(name) = (unsafe { Slice::borrow_text(name, name_len) }) else {
            return false;
        };

        HeaderField::new(name, "").sensitive()
    })
}

/// A decoded field section, as a decoder hands it back.
pub struct Fields(pub Vec<HeaderField>);

/// Builds an empty [`Fields`].
///
/// For a caller assembling a section by hand rather than decoding one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_new() -> *mut Fields {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Fields(Vec::new())))
    })
}

/// Appends one field, returning whether the arguments were usable.
///
/// # Safety
///
/// `fields` must either be null or be a handle that has not been freed, and
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_fields_append(fields: Option<&mut Fields>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(fields), Some(name), Some(value)) = (fields, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return false;
        };

        fields.0.push(HeaderField::new(name, value));
        true
    })
}

/// Releases a [`Fields`].
///
/// # Safety
///
/// `fields` must come from a decode call and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_fields_free(fields: *mut Fields) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `fields` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(fields) }
    })
}

/// How many fields the section holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_count(fields: Option<&Fields>) -> usize {
    crate::ffi::Guard::run(move || {
        fields.map_or(0, |fields| fields.0.len())
    })
}

/// The name of the field at `index`, borrowed from `fields`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_name(fields: Option<&Fields>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(fields.and_then(|fields| fields.0.get(index)).map(|field| field.name.as_str()))
    })
}

/// The value of the field at `index`, borrowed from `fields`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_value(fields: Option<&Fields>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(fields.and_then(|fields| fields.0.get(index)).map(|field| field.value.as_bytes()))
    })
}

/// Whether the field at `index` is never-indexed: it arrived in a
/// never-indexed representation, or was marked so to leave in one (RFC 7541
/// §6.2.3, RFC 9204 §4.5.4).
///
/// False for an index past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_never_indexed(fields: Option<&Fields>, index: usize) -> bool {
    crate::ffi::Guard::run(move || {
        fields.and_then(|fields| fields.0.get(index)).is_some_and(|field| field.never_indexed)
    })
}

/// Marks the field at `index` never-indexed or not, returning whether there
/// was such a field.
///
/// An encoder handed the section through `soyokaze_hpack_encode_fields` or
/// `soyokaze_qpack_encode_fields` then sends it in a never-indexed
/// representation. Credentials (`soyokaze_field_is_sensitive`) are sent that
/// way whatever this says.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_set_never_indexed(fields: Option<&mut Fields>, index: usize, never_indexed: bool) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(field) = fields.and_then(|fields| fields.0.get_mut(index)) else {
            return false;
        };

        field.never_indexed = never_indexed;
        true
    })
}

/// The largest value a prefix of `prefix_bits` can hold on its own.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_integer_limit(prefix_bits: u8) -> u64 {
    crate::ffi::Guard::run(move || {
        crate::codecs::fields::Integer::limit(prefix_bits)
    })
}

/// Encodes a prefixed integer, owned by the caller.
///
/// `flags` fills the bits above the prefix, which is how each format spells
/// out what the representation is. An empty buffer comes back when
/// `prefix_bits` is not between 1 and 8, which no representation uses.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_integer_encode(value: u64, prefix_bits: u8, flags: u8) -> Buffer {
    crate::ffi::Guard::run(move || {
        if !crate::codecs::fields::Integer::valid_prefix(prefix_bits) {
            return Buffer::EMPTY;
        }

        let mut out = Vec::new();
        crate::codecs::fields::Integer::encode(&mut out, value, prefix_bits, flags);
        Buffer::new(out)
    })
}

/// Decodes a prefixed integer, writing the value through `out` and how many
/// octets it took through `read`.
///
/// Returns whether it decoded; what went wrong is written through `error`,
/// which is an invalid argument when `prefix_bits` is not between 1 and 8.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out`, `read` and `error` must either be null or be writable. `out` and
/// `read` stay raw pointers: `uint64_t` and `size_t` are one C type on LP64
/// platforms such as Linux, so C may pass the same pointer for both, which
/// two `&mut` references may not be. Should it, `read` wins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_integer_decode(data: *const u8, data_len: usize, prefix_bits: u8, out: *mut u64, read: *mut usize, error: Option<&mut MaybeUninit<Error>>) -> bool {
    crate::ffi::Guard::run(move || {
        if !crate::codecs::fields::Integer::valid_prefix(prefix_bits) {
            Error::report(error, Error::Invalid);
            return false;
        }

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            Error::report(error, Error::Invalid);
            return false;
        };

        match crate::codecs::fields::Integer::decode(data, prefix_bits) {
            Ok((consumed, value)) => {
                if !out.is_null() {
                    // SAFETY: not null, and the caller promises it is writable.
                    unsafe { out.write(value) };
                }

                if !read.is_null() {
                    // SAFETY: not null, and the caller promises it is writable.
                    unsafe { read.write(consumed) };
                }

                Error::report(error, Error::Ok);
                true
            }
            Err(failure) => {
                Error::report(error, Error::of(&failure));
                false
            }
        }
    })
}

/// Whether Huffman coding would make a value shorter.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_string_prefers_huffman(data: *const u8, data_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        crate::codecs::fields::StringLiteral::prefers_huffman(unsafe { Slice::borrow(data, data_len) }.unwrap_or_default())
    })
}

/// The widest prefix a string literal can be written with.
///
/// The bit just above the prefix carries the Huffman mark, so an eight-bit
/// prefix would leave no room for it. Both compression formats stay at or
/// under this.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_string_max_prefix_bits() -> u8 {
    crate::ffi::Guard::run(move || {
        crate::codecs::fields::StringLiteral::MAX_PREFIX_BITS
    })
}

/// Encodes a string literal, owned by the caller.
///
/// `huffman` picks the coding outright; [`soyokaze_string_encode_shorter`]
/// picks whichever comes out smaller instead. An empty buffer comes back when
/// `prefix_bits` is zero or past [`soyokaze_string_max_prefix_bits`], which
/// no representation uses.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_string_encode(data: *const u8, data_len: usize, prefix_bits: u8, flags: u8, huffman: bool) -> Buffer {
    crate::ffi::Guard::run(move || {
        if prefix_bits == 0 || prefix_bits > crate::codecs::fields::StringLiteral::MAX_PREFIX_BITS {
            return Buffer::EMPTY;
        }

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        let mut out = Vec::new();
        crate::codecs::fields::StringLiteral::encode(&mut out, data, prefix_bits, flags, huffman);
        Buffer::new(out)
    })
}

/// Encodes a string literal with whichever coding comes out shorter.
///
/// # Safety
///
/// As [`soyokaze_string_encode`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_string_encode_shorter(data: *const u8, data_len: usize, prefix_bits: u8, flags: u8) -> Buffer {
    crate::ffi::Guard::run(move || {
        if prefix_bits == 0 || prefix_bits > crate::codecs::fields::StringLiteral::MAX_PREFIX_BITS {
            return Buffer::EMPTY;
        }

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        let mut out = Vec::new();
        crate::codecs::fields::StringLiteral::encode_shorter(&mut out, data, prefix_bits, flags);
        Buffer::new(out)
    })
}

/// Decodes a string literal through `out`, and how many octets it took through
/// `read`.
///
/// Returns whether it decoded; what went wrong is written through `error`.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out`, `read` and `error` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_string_decode(data: *const u8, data_len: usize, prefix_bits: u8, out: Option<&mut MaybeUninit<Buffer>>, read: Option<&mut MaybeUninit<usize>>, error: Option<&mut MaybeUninit<Error>>) -> bool {
    crate::ffi::Guard::run(move || {
        if prefix_bits == 0 || prefix_bits > crate::codecs::fields::StringLiteral::MAX_PREFIX_BITS {
            Error::report(error, Error::Invalid);
            return false;
        }

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            Error::report(error, Error::Invalid);
            return false;
        };

        match crate::codecs::fields::StringLiteral::decode(data, prefix_bits) {
            Ok((consumed, octets)) => {
                if let Some(out) = out {
                    out.write(Buffer::new(octets));
                }

                if let Some(read) = read {
                    read.write(consumed);
                }

                Error::report(error, Error::Ok);
                true
            }
            Err(failure) => {
                Error::report(error, Error::of(&failure));
                false
            }
        }
    })
}

/// A reverse index over a static table: field to index.
///
/// Built over whichever table [`soyokaze_hpack_static_index`] or
/// [`soyokaze_qpack_static_index`] hands back, and borrowed from the library
/// rather than owned, so nothing here is freed.
///
/// [`soyokaze_hpack_static_index`]: crate::ffi::codecs::hpack::soyokaze_hpack_static_index
/// [`soyokaze_qpack_static_index`]: crate::ffi::codecs::qpack::soyokaze_qpack_static_index
pub type Index = StaticIndex;

/// Looks a field up in a static index.
///
/// Writes the lowest index carrying the name through `name_index`, and the
/// index carrying both name and value through `exact`. Either is `-1` when
/// there is none. Returns whether the name was found at all.
///
/// # Safety
///
/// `index` must either be null or be an index the library handed back, `name`
/// and `value` must point to their stated number of readable octets, and
/// `name_index` and `exact` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_static_index_lookup(index: Option<&Index>, name: *const u8, name_len: usize, value: *const u8, value_len: usize, name_index: *mut i64, exact: *mut i64) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(index), Some(name), Some(value)) = (index, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return false;
        };

        let (first, matched) = index.lookup(name, value);

        if !name_index.is_null() {
            // SAFETY: `name_index` is writable when it is not null, as the caller
            // promises.
            unsafe { *name_index = first.map_or(-1, |first| first as i64) };
        }

        if !exact.is_null() {
            // SAFETY: `exact` is writable when it is not null, as the caller
            // promises.
            unsafe { *exact = matched.map_or(-1, |matched| matched as i64) };
        }

        first.is_some()
    })
}
