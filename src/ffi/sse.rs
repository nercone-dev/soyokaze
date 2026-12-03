//! Server-sent events, from C.
//!
//! The same pieces as [`crate::sse`]: an [`EventStream`] fed a
//! `text/event-stream` body in pieces, and each [`Event`] it hands back.
//! Reading a response's body into the stream is the caller's: push what it
//! delivers and call [`soyokaze_event_stream_next_event`] until it hands
//! back nothing, as [`EventStream`] documents.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::Slice;
use crate::sse::{Event, EventStream};

/// How much one event stream may hold in memory.
///
/// The C half of [`EventLimits`], field for field; each count means what it
/// means in Rust. Start from [`soyokaze_event_limits_default`].
///
/// [`EventLimits`]: crate::sse::EventLimits
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventLimits {
    /// The longest line, in octets, without its line ending.
    pub max_line: usize,
    /// The most octets an event's data may gather.
    pub max_event: usize,
}

impl EventLimits {
    /// The [`EventLimits`] this stands for.
    ///
    /// [`EventLimits`]: crate::sse::EventLimits
    pub fn parse(&self) -> crate::sse::EventLimits {
        crate::sse::EventLimits { max_line: self.max_line, max_event: self.max_event }
    }

    /// The C half of `limits`.
    pub fn build(limits: &crate::sse::EventLimits) -> Self {
        Self { max_line: limits.max_line, max_event: limits.max_event }
    }
}

impl crate::ffi::Fallback for EventLimits {
    fn fallback() -> Self {
        Self { max_line: 0, max_event: 0 }
    }
}

/// The default ceilings.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_limits_default() -> EventLimits {
    crate::ffi::Guard::run(move || {
        EventLimits::build(&crate::sse::EventLimits::default())
    })
}

/// The media type of an event stream, borrowed from the library.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_media_type() -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::text(EventStream::MEDIA_TYPE)
    })
}

/// Builds an empty [`EventStream`] bounded by `limits`, or by the defaults
/// for a null `limits`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_new(limits: Option<&EventLimits>) -> *mut EventStream {
    crate::ffi::Guard::run(move || {
        let limits = limits.map_or_else(crate::sse::EventLimits::default, EventLimits::parse);
        Box::into_raw(Box::new(EventStream::new(limits)))
    })
}

/// Releases an [`EventStream`].
///
/// # Safety
///
/// `stream` must come from [`soyokaze_event_stream_new`] and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_event_stream_free(stream: *mut EventStream) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `stream` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(stream) }
    })
}

/// Adds the next octets of the body ([`EventStream::push`]); they may split
/// a line anywhere. A null `data` pushes nothing.
///
/// # Safety
///
/// `stream` must either be null or be a handle that has not been freed, and
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_event_stream_push(stream: Option<&mut EventStream>, data: *const u8, data_len: usize, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(stream) = stream else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();

        ErrorHandle::conclude(error, stream.push(data))
    })
}

/// Marks the end of the body ([`EventStream::finish`]).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_finish(stream: Option<&mut EventStream>) {
    crate::ffi::Guard::run(move || {
        if let Some(stream) = stream {
            stream.finish();
        }
    })
}

/// Reads the lines pushed so far up to the next event dispatched
/// ([`EventStream::next_event`]), handing it back through `out`, owned by
/// the caller and freed with [`soyokaze_event_free`].
///
/// `out` is set to null when the lines pushed so far dispatch no further
/// event: push more, or the stream is over if it has been finished.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_next_event(stream: Option<&mut EventStream>, out: Option<&mut MaybeUninit<*mut Event>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(stream), Some(out)) = (stream, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, stream.next_event().map(|event| event.map_or(std::ptr::null_mut(), |event| Box::into_raw(Box::new(event)))))
    })
}

/// The last event ID string, borrowed from `stream` and valid until it is
/// next changed or freed; empty when there is none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_last_event_id(stream: Option<&EventStream>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(stream.map(EventStream::last_event_id))
    })
}

/// Reads the reconnection time, in milliseconds, through `out`, returning
/// whether a valid `retry` field has come.
///
/// `out` is written only when one has, so a caller may pass null just to
/// test for it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_stream_retry(stream: Option<&EventStream>, out: Option<&mut MaybeUninit<u64>>) -> bool {
    crate::ffi::Guard::run(move || {
        let Some(retry) = stream.and_then(EventStream::retry) else {
            return false;
        };

        if let Some(out) = out {
            out.write(retry);
        }

        true
    })
}

/// Releases an [`Event`].
///
/// # Safety
///
/// `event` must come from [`soyokaze_event_stream_next_event`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_event_free(event: *mut Event) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `event` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(event) }
    })
}

/// The event type, borrowed from `event`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_type(event: Option<&Event>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(event.map(|event| event.event.as_str()))
    })
}

/// The event's data, borrowed from `event`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_data(event: Option<&Event>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(event.map(|event| event.data.as_str()))
    })
}

/// The last event ID when the event was dispatched, borrowed from `event`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_event_id(event: Option<&Event>) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(event.map(|event| event.id.as_str()))
    })
}
