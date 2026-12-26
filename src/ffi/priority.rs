//! The C ABI over [`crate::priority`]: the Extensible Prioritization Scheme
//! (RFC 9218).

use std::mem::MaybeUninit;

use crate::ffi::api::client::ConnectionHandle;
use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Runtime, Slice};
use crate::types::{Message, StreamID};

/// A response's priority, as C sees [`crate::priority::Priority`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Priority {
    /// From 0, the most urgent, to 7, the least.
    pub urgency: u8,
    /// Whether the response is useful a piece at a time.
    pub incremental: bool,
}

impl From<crate::priority::Priority> for Priority {
    fn from(priority: crate::priority::Priority) -> Self {
        Self { urgency: priority.urgency, incremental: priority.incremental }
    }
}

impl From<Priority> for crate::priority::Priority {
    /// An urgency past 7 is taken as 7, as [`crate::priority::Priority::new`]
    /// does.
    fn from(priority: Priority) -> Self {
        Self::new(priority.urgency, priority.incremental)
    }
}

/// The priority a response has when nothing says otherwise: urgency 3, not
/// incremental (RFC 9218 §4).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_priority_default() -> Priority {
    crate::ffi::Guard::run(move || {
        crate::priority::Priority::DEFAULT.into()
    })
}

/// The priority a `Priority` field value states:
/// [`crate::priority::Priority::parse`]. A value that does not parse, and a
/// member that is out of range, leave the default, as RFC 9218 §4 requires.
///
/// # Safety
///
/// `value` must be null or point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_priority_parse(value: *const u8, value_len: usize) -> Priority {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let value = unsafe { Slice::borrow(value, value_len) }.unwrap_or_default();
        crate::priority::Priority::parse(value).into()
    })
}

/// `priority` with what a `Priority` field value states laid over it, the
/// members it leaves out kept: [`crate::priority::Priority::merged`], how a
/// server's answer combines with the client's request (RFC 9218 §8).
///
/// # Safety
///
/// As [`soyokaze_priority_parse`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_priority_merged(priority: Priority, value: *const u8, value_len: usize) -> Priority {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let value = unsafe { Slice::borrow(value, value_len) }.unwrap_or_default();
        crate::priority::Priority::from(priority).merged(value).into()
    })
}

/// The priority `message`'s `Priority` field asks for, or the default when
/// it has none: [`crate::priority::Priority::of`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_priority_of(message: Option<&Message>) -> Priority {
    crate::ffi::Guard::run(move || {
        message.map_or(crate::priority::Priority::DEFAULT, |message| crate::priority::Priority::of(&message.headers)).into()
    })
}

/// The `Priority` field value that states `priority`, leaving out the
/// members at their defaults; empty for the default itself, which the field
/// need not be sent for. Free with `soyokaze_buffer_free`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_priority_to_field(priority: Priority) -> Buffer {
    crate::ffi::Guard::run(move || {
        Buffer::new(crate::priority::Priority::from(priority).to_field().into_bytes())
    })
}

/// Reprioritizes the response on stream `stream_id` of `connection`:
/// [`crate::versions::connection::AnyConnection::prioritize`].
///
/// On a client it sends PRIORITY_UPDATE, unless the server said it does not
/// use RFC 9218's signals; on a server it changes the order responses are
/// sent in. `*sent` says whether anything took effect.
///
/// # Safety
///
/// `runtime` and `connection` must be handles that have not been freed, and
/// `sent` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_connection_prioritize(runtime: Option<&Runtime>, connection: Option<&ConnectionHandle>, stream_id: u64, priority: Priority, sent: Option<&mut MaybeUninit<bool>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(connection), Some(sent)) = (runtime, connection, sent) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let ConnectionHandle { connection: Some(connection), interrupt } = connection else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = runtime.block_on(interrupt.guard(connection.prioritize(StreamID(stream_id), priority.into())));
        ErrorHandle::complete(sent, error, result)
    })
}
