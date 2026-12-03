//! HPACK, the HTTP/2 field compression format, from C.
//!
//! Fields cross as [`Field`] in and [`Fields`] out, the shared vocabulary in
//! [`crate::ffi::codecs::fields`]. An encoder and a decoder are stateful —
//! each keeps a dynamic table — so one handle serves one connection's
//! lifetime, blocks fed in the order they travel.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::codecs::fields::{Field, Fields};
use crate::ffi::{Buffer, Slice};
use crate::codecs::hpack::{Decoder, DynamicTable, Encoder, StaticTable};

/// The capacity a dynamic table starts at.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_default_capacity() -> usize {
    crate::ffi::Guard::run(move || {
        DynamicTable::DEFAULT_CAPACITY
    })
}

/// The capacity an encoder bounds itself to unless told otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_default_capacity_limit() -> usize {
    crate::ffi::Guard::run(move || {
        Encoder::DEFAULT_CAPACITY_LIMIT
    })
}

/// How large one decoded section may grow unless told otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_default_max_decoded_size() -> usize {
    crate::ffi::Guard::run(move || {
        Decoder::DEFAULT_MAX_DECODED_SIZE
    })
}

/// How many entries the static table holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_static_count() -> usize {
    crate::ffi::Guard::run(move || {
        StaticTable::entries().len()
    })
}

/// The lowest index the static table is numbered from.
///
/// HPACK numbers its static table from one, which is the only way it differs
/// from QPACK here.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_static_base() -> usize {
    crate::ffi::Guard::run(move || {
        1
    })
}

/// The name of the static table entry at `index`, borrowed from the library.
///
/// `index` is the wire index, so it starts at [`soyokaze_hpack_static_base`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_static_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(index.checked_sub(1).and_then(|offset| StaticTable::entries().get(offset)).map(|field| field.name.as_str()))
    })
}

/// The value of the static table entry at `index`, borrowed from the library.
///
/// As [`soyokaze_hpack_static_name`] for how `index` is numbered.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_static_value(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(index.checked_sub(1).and_then(|offset| StaticTable::entries().get(offset)).map(|field| field.value.as_bytes()))
    })
}

/// The reverse index over the static table, borrowed from the library.
///
/// Passed to `soyokaze_static_index_lookup`, and never freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_static_index() -> *const crate::ffi::codecs::fields::Index {
    crate::ffi::Guard::run(move || -> *const crate::ffi::codecs::fields::Index { StaticTable::index() })
}

/// Looks a field up in the static table.
///
/// Writes the index through `out` and whether the value matched too through
/// `exact`, and returns whether the name was found at all.
///
/// # Safety
///
/// `name` and `value` must point to their stated number of readable octets,
/// and `out` and `exact` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_static_find(name: *const u8, name_len: usize, value: *const u8, value_len: usize, out: Option<&mut MaybeUninit<usize>>, exact: Option<&mut MaybeUninit<bool>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(name), Some(value)) = (unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return false;
        };

        let Some((index, matched)) = StaticTable::find(&crate::codecs::fields::HeaderField::new(name, value)) else {
            return false;
        };

        if let Some(out) = out {
            out.write(index);
        }

        if let Some(exact) = exact {
            exact.write(matched);
        }

        true
    })
}

/// How many octets the entries in a dynamic table add up to.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_size(table: Option<&DynamicTable>) -> usize {
    crate::ffi::Guard::run(move || {
        table.map_or(0, |table| table.size())
    })
}

/// What the dynamic table is currently sized to.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_capacity(table: Option<&DynamicTable>) -> usize {
    crate::ffi::Guard::run(move || {
        table.map_or(0, |table| table.capacity())
    })
}

/// How many entries the dynamic table holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_len(table: Option<&DynamicTable>) -> usize {
    crate::ffi::Guard::run(move || {
        table.map_or(0, |table| table.len())
    })
}

/// Whether the dynamic table holds nothing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_is_empty(table: Option<&DynamicTable>) -> bool {
    crate::ffi::Guard::run(move || {
        table.is_none_or(|table| table.is_empty())
    })
}

/// The name of the dynamic table entry at `index`, borrowed from the table.
///
/// `index` counts from the most recent insertion, as the wire numbers it once
/// the static table is passed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_name(table: Option<&DynamicTable>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(table.and_then(|table| table.get(index)).map(|field| field.name.as_str()))
    })
}

/// The value of the dynamic table entry at `index`, borrowed from the table.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_table_value(table: Option<&DynamicTable>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(table.and_then(|table| table.get(index)).map(|field| field.value.as_bytes()))
    })
}

/// Looks a field up in a dynamic table.
///
/// As [`soyokaze_hpack_static_find`], over the dynamic table instead.
///
/// # Safety
///
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_table_find(table: Option<&DynamicTable>, name: *const u8, name_len: usize, value: *const u8, value_len: usize, out: Option<&mut MaybeUninit<usize>>, exact: Option<&mut MaybeUninit<bool>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(table), Some(name), Some(value)) = (table, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return false;
        };

        let Some((index, matched)) = table.find(&crate::codecs::fields::HeaderField::new(name, value)) else {
            return false;
        };

        if let Some(out) = out {
            out.write(index);
        }

        if let Some(exact) = exact {
            exact.write(matched);
        }

        true
    })
}

/// Builds an HPACK encoder with the default dynamic table capacity.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_new() -> *mut Encoder {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Encoder::new()))
    })
}

/// Releases an HPACK encoder.
///
/// # Safety
///
/// `encoder` must come from [`soyokaze_hpack_encoder_new`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_encoder_free(encoder: *mut Encoder) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `encoder` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(encoder) }
    })
}

/// Records the peer's `SETTINGS_HEADER_TABLE_SIZE`.
///
/// The encoder may never size its table above this.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_set_max_capacity(encoder: Option<&mut Encoder>, max_capacity: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(encoder) = encoder else {
            return false;
        };

        encoder.set_max_capacity(max_capacity);
        true
    })
}

/// Bounds the capacity the encoder keeps, whatever the peer permits.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_set_capacity_limit(encoder: Option<&mut Encoder>, capacity_limit: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(encoder) = encoder else {
            return false;
        };

        encoder.set_capacity_limit(capacity_limit);
        true
    })
}

/// Encodes one field section as a block, owned by the caller.
///
/// The block updates the encoder's dynamic table as it is built, so blocks
/// must be sent in the order they were encoded. An empty buffer with a null
/// pointer means an argument was unusable.
///
/// # Safety
///
/// `encoder` must be a handle that has not been freed, and `fields` must
/// point to `field_count` readable [`Field`] values whose own pointers are
/// valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_encode(encoder: Option<&mut Encoder>, fields: *const Field, field_count: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `fields` is null or points to `field_count`
        // readable fields whose slices are null or point to their stated number of
        // readable octets.
        let (Some(encoder), Some(fields)) = (encoder, unsafe { Field::parse_all(fields, field_count) }) else {
            return Buffer::EMPTY;
        };

        Buffer::new(encoder.encode(&fields))
    })
}

/// [`soyokaze_hpack_encode`] over a [`Fields`] handle, which carries each
/// field's never-indexed mark as well as its name and value.
///
/// This is what an intermediary forwards a decoded section through: a field
/// that arrived never-indexed goes out never-indexed (RFC 7541 §6.2.3). The
/// handle is only read. An empty buffer with a null pointer means an argument
/// was unusable.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encode_fields(encoder: Option<&mut Encoder>, fields: Option<&Fields>) -> Buffer {
    crate::ffi::Guard::run(move || {
        let (Some(encoder), Some(fields)) = (encoder, fields) else {
            return Buffer::EMPTY;
        };

        Buffer::new(encoder.encode(&fields.0))
    })
}

/// What the encoder bounds its own table to, whatever the peer permits.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_capacity_limit(encoder: Option<&Encoder>) -> usize {
    crate::ffi::Guard::run(move || {
        encoder.map_or(0, |encoder| encoder.capacity_limit())
    })
}

/// The peer's `SETTINGS_HEADER_TABLE_SIZE`, as last recorded.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_max_capacity(encoder: Option<&Encoder>) -> usize {
    crate::ffi::Guard::run(move || {
        encoder.map_or(0, |encoder| encoder.max_capacity())
    })
}

/// The encoder's dynamic table, borrowed until the encoder is freed or
/// encodes again.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_encoder_table(encoder: Option<&Encoder>) -> *const DynamicTable {
    crate::ffi::Guard::run(move || {
        match encoder {
            Some(encoder) => encoder.dynamic_table(),
            None => std::ptr::null(),
        }
    })
}

/// What the encoder would reference a field by, across both tables.
///
/// Writes the index through `out` and whether the value matched too through
/// `exact`, and returns whether either table carries the name.
///
/// # Safety
///
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_encoder_reference(encoder: Option<&Encoder>, name: *const u8, name_len: usize, value: *const u8, value_len: usize, out: Option<&mut MaybeUninit<usize>>, exact: Option<&mut MaybeUninit<bool>>) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(encoder), Some(name), Some(value)) = (encoder, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return false;
        };

        let Some((index, matched)) = encoder.reference(&crate::codecs::fields::HeaderField::new(name, value)) else {
            return false;
        };

        if let Some(out) = out {
            out.write(index);
        }

        if let Some(exact) = exact {
            exact.write(matched);
        }

        true
    })
}

/// Encodes one field onto the end of a block, owned by the caller.
///
/// Updates the encoder's dynamic table exactly as encoding a whole section
/// would, so a caller assembling a block field by field must send what it
/// builds in order.
///
/// # Safety
///
/// `encoder` must either be null or be a handle that has not been freed, and
/// `name` and `value` must point to their stated number of readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_encode_field(encoder: Option<&mut Encoder>, name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets; `value` is null or points to `value_len` readable
        // octets; all of which outlive this call.
        let (Some(encoder), Some(name), Some(value)) = (encoder, unsafe { Slice::borrow_text(name, name_len) }, unsafe { Slice::borrow(value, value_len) }) else {
            return Buffer::EMPTY;
        };

        let mut out = Vec::new();
        encoder.encode_field(&mut out, &crate::codecs::fields::HeaderField::new(name, value));
        Buffer::new(out)
    })
}

/// Builds an HPACK decoder with the default ceilings.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_decoder_new() -> *mut Decoder {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Decoder::new()))
    })
}

/// Releases an HPACK decoder.
///
/// # Safety
///
/// `decoder` must come from [`soyokaze_hpack_decoder_new`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_decoder_free(decoder: *mut Decoder) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `decoder` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(decoder) }
    })
}

/// Caps how large one decoded section may grow.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_decoder_set_max_decoded_size(decoder: Option<&mut Decoder>, max_size: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(decoder) = decoder else {
            return false;
        };

        decoder.set_max_decoded_size(max_size);
        true
    })
}

/// Records this side's advertised `SETTINGS_HEADER_TABLE_SIZE`, once the
/// peer has acknowledged it.
///
/// The table is not resized: only the peer's encoder does that, and when it
/// is larger than the new ceiling the next block has to open with a size
/// update; see [`Decoder::set_max_capacity`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_decoder_set_max_capacity(decoder: Option<&mut Decoder>, max_capacity: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(decoder) = decoder else {
            return false;
        };

        decoder.set_max_capacity(max_capacity);
        true
    })
}

/// Decodes one block into a [`Fields`] handle.
///
/// Blocks must be fed in the order they arrived, since each updates the
/// decoder's dynamic table.
///
/// # Safety
///
/// `decoder` must be a handle that has not been freed, `block` must point to
/// `block_len` readable octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_decode(decoder: Option<&mut Decoder>, block: *const u8, block_len: usize, out: Option<&mut MaybeUninit<*mut Fields>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(decoder) = decoder else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let Some(block) = (unsafe { Slice::borrow(block, block_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match decoder.decode(block) {
            Ok(fields) => {
                out.write(Box::into_raw(Box::new(Fields(fields))));
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &crate::errors::Error::from(failure)),
        }
    })
}

/// The decoder's dynamic table, borrowed until the decoder is freed or decodes
/// again.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_hpack_decoder_table(decoder: Option<&Decoder>) -> *const DynamicTable {
    crate::ffi::Guard::run(move || {
        match decoder {
            Some(decoder) => decoder.dynamic_table(),
            None => std::ptr::null(),
        }
    })
}

/// The field an index addresses, across both tables.
///
/// Writes the name and value through `name` and `value`, borrowed from the
/// decoder, and returns whether the index addressed anything.
///
/// # Safety
///
/// `name` and `value` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_hpack_decoder_resolve(decoder: Option<&Decoder>, index: u64, name: *mut Slice, value: *mut Slice) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(decoder) = decoder else {
            return false;
        };

        let Ok(field) = decoder.resolve(index) else {
            return false;
        };

        if !name.is_null() {
            // SAFETY: `name` is writable when it is not null, as the caller
            // promises.
            unsafe { *name = Slice::text(field.name.as_str()) };
        }

        if !value.is_null() {
            // SAFETY: `value` is writable when it is not null, as the caller
            // promises.
            unsafe { *value = Slice::new(field.value.as_bytes()) };
        }

        true
    })
}
