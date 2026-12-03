//! What every HTTP version shares, from C.
//!
//! [`Buffer`] is the read buffer a connection fills from its transport, and
//! [`Fields`] is the pseudo-field vocabulary HTTP/2 and HTTP/3 turn a message
//! into and back — the same two pieces as [`crate::versions::common`]. The
//! read buffer crosses because a caller resuming a connection by hand has to
//! hand back whatever was read past the end of the last message.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::codecs::fields::Fields as FieldSection;
use crate::ffi::{Buffer as Octets, Slice};
use crate::types::{Message, Version};
use crate::versions::common::{Buffer, Fields};

/// How many octets one read asks the transport for unless told otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_default_chunk_size() -> usize {
    crate::ffi::Guard::run(move || {
        Buffer::DEFAULT_CHUNK_SIZE
    })
}

/// How many times the chunk size may double as a body keeps arriving.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_chunk_ramp() -> usize {
    crate::ffi::Guard::run(move || {
        Buffer::CHUNK_RAMP
    })
}

/// Whether a buffer of this shape is worth shrinking back.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_oversized(capacity: usize, len: usize, idle_capacity: usize) -> bool {
    crate::ffi::Guard::run(move || {
        Buffer::oversized(capacity, len, idle_capacity)
    })
}

/// Builds an empty read buffer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_new() -> *mut Buffer {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Buffer::new()))
    })
}

/// Builds an empty read buffer that asks the transport for `chunk_size`
/// octets at a time.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_with_chunk_size(chunk_size: usize) -> *mut Buffer {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(Buffer::with_chunk_size(chunk_size.min(Buffer::MAXIMUM_CHUNK_SIZE))))
    })
}

/// Releases a read buffer.
///
/// # Safety
///
/// `buffer` must come from one of the constructors here and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_read_buffer_free(buffer: *mut Buffer) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `buffer` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(buffer) }
    })
}

/// How many octets one read asks the transport for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_chunk_size(buffer: Option<&Buffer>) -> usize {
    crate::ffi::Guard::run(move || {
        buffer.map_or(0, |buffer| buffer.chunk_size())
    })
}

/// Sets how many octets one read asks the transport for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_set_chunk_size(buffer: Option<&mut Buffer>, chunk_size: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(buffer) = buffer else {
            return false;
        };

        buffer.set_chunk_size(chunk_size);
        true
    })
}

/// How many octets are waiting to be read out.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_len(buffer: Option<&Buffer>) -> usize {
    crate::ffi::Guard::run(move || {
        buffer.map_or(0, |buffer| buffer.len())
    })
}

/// Whether nothing is waiting to be read out.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_is_empty(buffer: Option<&Buffer>) -> bool {
    crate::ffi::Guard::run(move || {
        buffer.is_none_or(|buffer| buffer.is_empty())
    })
}

/// Whether the transport underneath has ended.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_eof(buffer: Option<&Buffer>) -> bool {
    crate::ffi::Guard::run(move || {
        buffer.is_some_and(|buffer| buffer.eof())
    })
}

/// How many octets the buffer has room for without growing.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_capacity(buffer: Option<&Buffer>) -> usize {
    crate::ffi::Guard::run(move || {
        buffer.map_or(0, |buffer| buffer.capacity())
    })
}

/// What is waiting to be read out, borrowed from the buffer.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_bytes(buffer: Option<&Buffer>) -> Slice {
    crate::ffi::Guard::run(move || {
        match buffer {
            Some(buffer) => Slice::new(buffer.as_slice()),
            None => Slice::ABSENT,
        }
    })
}

/// Adds octets to the buffer, as a read from the transport would.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_read_buffer_extend(buffer: Option<&mut Buffer>, data: *const u8, data_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let (Some(buffer), Some(data)) = (buffer, unsafe { Slice::borrow(data, data_len) }) else {
            return false;
        };

        buffer.as_bytes_mut().extend_from_slice(data);
        true
    })
}

/// Drops the first `count` octets, which have been dealt with.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_consume(buffer: Option<&mut Buffer>, count: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(buffer) = buffer else {
            return false;
        };

        buffer.consume(count);
        true
    })
}

/// Takes the first `count` octets out, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_take(buffer: Option<&mut Buffer>, count: usize) -> Octets {
    crate::ffi::Guard::run(move || {
        match buffer {
            Some(buffer) => Octets::new(buffer.take(count).to_vec()),
            None => Octets::EMPTY,
        }
    })
}

/// Shrinks the buffer back when it has grown past `idle_capacity` and is idle.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_read_buffer_reclaim(buffer: Option<&mut Buffer>, idle_capacity: usize) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(buffer) = buffer else {
            return false;
        };

        buffer.reclaim(idle_capacity);
        true
    })
}

/// How many request pseudo-fields there are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_pseudo_request_count() -> usize {
    crate::ffi::Guard::run(move || {
        Fields::PSEUDO_REQUEST.len()
    })
}

/// The request pseudo-field at `index`, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_pseudo_request_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(Fields::PSEUDO_REQUEST.get(index).copied())
    })
}

/// How many response pseudo-fields there are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_pseudo_response_count() -> usize {
    crate::ffi::Guard::run(move || {
        Fields::PSEUDO_RESPONSE.len()
    })
}

/// The response pseudo-field at `index`, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_pseudo_response_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(Fields::PSEUDO_RESPONSE.get(index).copied())
    })
}

/// How many connection-specific field names there are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_connection_specific_count() -> usize {
    crate::ffi::Guard::run(move || {
        Fields::CONNECTION_SPECIFIC.len()
    })
}

/// The connection-specific field name at `index`, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_connection_specific_name(index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(Fields::CONNECTION_SPECIFIC.get(index).copied())
    })
}

/// Whether a field belongs to one HTTP/1.x connection and so may not be
/// carried over HTTP/2 or HTTP/3.
///
/// # Safety
///
/// `name` must either be null or point to `name_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_specific(name: *const u8, name_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(name, name_len) } {
            Some(name) => Fields::connection_specific(name),
            None => false,
        }
    })
}

/// A status code as a `:status` value, borrowed from the library for the codes
/// it keeps rendered and owned by the caller otherwise.
///
/// Always comes back owned, so it is always freed with
/// `soyokaze_buffer_free`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_pseudo_status(status_code: u16) -> Octets {
    crate::ffi::Guard::run(move || {
        Octets::new(Fields::status(status_code).into_bytes())
    })
}

/// Turns a message into the field section HTTP/2 and HTTP/3 send it as.
///
/// Pseudo-fields come first, then the ordinary fields with the
/// connection-specific ones dropped.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_of_message(message: Option<&Message>, out: Option<&mut MaybeUninit<*mut FieldSection>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(message) = message else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Fields::of(message) {
            Ok(fields) => {
                if let Some(out) = out {
                    out.write(Box::into_raw(Box::new(FieldSection(fields))));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// Turns a decoded field section back into a message.
///
/// `fields` is read, not consumed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_fields_to_message(fields: Option<&FieldSection>, version: i32, out: Option<&mut MaybeUninit<*mut Message>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let version = Version::of(version);

        let Some(fields) = fields else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match Fields::message(&fields.0, version) {
            Ok(message) => {
                if let Some(out) = out {
                    out.write(Box::into_raw(Box::new(message)));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}
