//! Carrying [`Error`] across the boundary.
//!
//! A fallible call returns a [`Status`], which says what kind of failure it was
//! and nothing more. Passing an `error` out parameter as well hands back an
//! [`Error`] handle, which carries the message that goes with it.

use std::mem::MaybeUninit;

use crate::errors::Error;
use crate::ffi::Slice;

/// What a call did, as a C enum.
///
/// [`Status::Ok`] is zero and every failure is non-zero, so a call may be
/// tested with `if (soyokaze_...(...))`. The variants past [`Status::IO`] have
/// no [`Error`] behind them: they are raised by the boundary itself, before the
/// crate is reached.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// The call succeeded.
    Ok = 0,
    /// The peer closed the connection, or it was closed under us.
    Closed = 1,
    /// The peer broke the protocol.
    Protocol = 2,
    /// The peer went past one of the ceilings in [`Limits`].
    ///
    /// [`Limits`]: crate::types::Limits
    Limit = 3,
    /// One stream failed; the connection itself stays usable.
    Stream = 4,
    /// An operation ran past its deadline.
    Timeout = 5,
    /// The TLS handshake failed, or a TLS object could not be built.
    TLS = 6,
    /// No usable HTTP version could be agreed on.
    Version = 7,
    /// The transport underneath failed.
    IO = 8,
    /// An argument was null where it may not be, or was not UTF-8.
    Invalid = 9,
    /// The runtime could not be built, the call was made without one, or a
    /// blocking call was made on a thread that is driving one.
    Runtime = 10,
    /// The library panicked during the call: a bug in the library. The
    /// handles the call was given may be left half-changed and are fit only
    /// to be freed.
    Panic = 11,
}

impl Status {
    /// The status a `soyokaze_status_t` names, or `None` when it names none.
    ///
    /// A status comes back from every fallible call, so a caller holding one
    /// in an `int` and passing it on is the ordinary way to use this ABI. A
    /// Rust enum holding a value it has no variant for is undefined behaviour
    /// rather than a value to be matched, so nothing arriving from C is taken
    /// for one until it has been read here.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::Closed,
            2 => Self::Protocol,
            3 => Self::Limit,
            4 => Self::Stream,
            5 => Self::Timeout,
            6 => Self::TLS,
            7 => Self::Version,
            8 => Self::IO,
            9 => Self::Invalid,
            10 => Self::Runtime,
            11 => Self::Panic,
            _ => return None,
        })
    }

    /// The status that stands for `error`.
    pub fn of(error: &Error) -> Self {
        match error {
            Error::Closed => Self::Closed,
            Error::Protocol(_) => Self::Protocol,
            Error::Invalid(_) => Self::Invalid,
            Error::Limit(_) => Self::Limit,
            Error::Stream { .. } => Self::Stream,
            Error::Timeout(_) => Self::Timeout,
            Error::TLS(_) => Self::TLS,
            Error::Version(_) => Self::Version,
            Error::IO(_) => Self::IO,
        }
    }

    /// A fixed description of the status, for a caller that has no [`Error`].
    pub fn message(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Closed => "connection closed",
            Self::Protocol => "protocol violation",
            Self::Limit => "limit exceeded",
            Self::Stream => "stream failed",
            Self::Timeout => "timed out",
            Self::TLS => "tls error",
            Self::Version => "version negotiation failed",
            Self::IO => "io error",
            Self::Invalid => "invalid argument",
            Self::Runtime => "runtime unavailable",
            Self::Panic => "the library panicked",
        }
    }
}

/// A failure, with the message that goes with it.
///
/// Produced through the `error` out parameter of a fallible call, and freed
/// with [`soyokaze_error_free`]. The message is rendered once, when the handle
/// is built, so [`soyokaze_error_message`] borrows rather than allocates.
///
/// [`Error::Stream`] is the one failure that carries more than a message, so
/// the stream it names and the code to reset it by are kept alongside rather
/// than left to be read out of the text.
pub struct ErrorHandle {
    /// What kind of failure it was.
    pub status: Status,
    /// What went wrong, as [`Error`] renders it.
    pub message: String,
    /// What went wrong, without the prefix the rendering adds.
    ///
    /// This is the payload the [`Error`] variant carries, which is what a
    /// caller narrowing a failure to one stream has to keep.
    pub reason: String,
    /// The stream that failed, on an [`Error::Stream`].
    pub stream_id: Option<crate::types::StreamID>,
    /// The protocol error code to reset that stream with.
    pub code: Option<u64>,
}

impl ErrorHandle {
    /// The handle that stands for `error`.
    pub fn new(error: &Error) -> Self {
        let (stream_id, code) = match error {
            Error::Stream { id, code, .. } => (Some(*id), Some(*code)),
            _ => (None, None),
        };

        Self { status: Status::of(error), message: error.to_string(), reason: Self::reason(error), stream_id, code }
    }

    /// The payload `error` carries, without the prefix its rendering adds.
    pub fn reason(error: &Error) -> String {
        match error {
            Error::Closed => String::new(),
            Error::Protocol(reason) | Error::Invalid(reason) | Error::Limit(reason) | Error::Timeout(reason) | Error::TLS(reason) | Error::Version(reason) => reason.clone(),
            Error::Stream { reason, .. } => reason.clone(),
            Error::IO(failure) => failure.to_string(),
        }
    }

    /// The [`Error`] a status and a reason stand for.
    ///
    /// [`Status::Runtime`] and [`Status::Panic`] are raised by the boundary
    /// itself, have no [`Error`] behind them, and read as
    /// [`Error::Protocol`], since a caller that builds one is describing a
    /// failure the crate would have called a protocol violation.
    pub fn build(status: Status, reason: String) -> Error {
        match status {
            Status::Ok | Status::Closed => Error::Closed,
            Status::Protocol | Status::Runtime | Status::Panic => Error::Protocol(reason),
            Status::Invalid => Error::Invalid(reason),
            Status::Limit => Error::Limit(reason),
            Status::Stream => Error::stream(crate::types::StreamID(0), 0, reason),
            Status::Timeout => Error::Timeout(reason),
            Status::TLS => Error::TLS(reason),
            Status::Version => Error::Version(reason),
            Status::IO => Error::IO(std::io::Error::other(reason)),
        }
    }

    /// Fails a call with `failure`: writes it through the `error` out
    /// parameter, and returns its status.
    ///
    /// A null `error` (`None`) gets no handle at all, so a caller that does
    /// not want the message may pass null and read only the status.
    pub fn fail(error: Option<&mut MaybeUninit<*mut ErrorHandle>>, failure: &Error) -> Status {
        if let Some(error) = error {
            error.write(Box::into_raw(Box::new(Self::new(failure))));
        }

        Status::of(failure)
    }

    /// Refuses a call with `status`: writes it through the `error` out
    /// parameter, and returns it.
    ///
    /// For the statuses that have no [`Error`] behind them — a null argument,
    /// text that is not UTF-8, a missing runtime.
    pub fn refuse(error: Option<&mut MaybeUninit<*mut ErrorHandle>>, status: Status) -> Status {
        if let Some(error) = error {
            let handle = Self { status, message: status.message().to_owned(), reason: status.message().to_owned(), stream_id: None, code: None };
            error.write(Box::into_raw(Box::new(handle)));
        }

        status
    }

    /// Refuses a call with `status` and a message of its own: writes both
    /// through the `error` out parameter, and returns the status.
    ///
    /// For a failure raised by the boundary that has more to say than
    /// [`Status::message`].
    pub fn refuse_with(error: Option<&mut MaybeUninit<*mut ErrorHandle>>, status: Status, message: &str) -> Status {
        if let Some(error) = error {
            let handle = Self { status, message: message.to_owned(), reason: message.to_owned(), stream_id: None, code: None };
            error.write(Box::into_raw(Box::new(handle)));
        }

        status
    }

    /// Answers [`Status::Closed`] for input that ends before what it holds
    /// does, by a call that only looks at octets already in hand.
    ///
    /// That asks for more input rather than reporting a failure, so there is
    /// no handle to free: null is written through `error`.
    pub fn incomplete(error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
        if let Some(error) = error {
            error.write(std::ptr::null_mut());
        }

        Status::Closed
    }

    /// Finishes a call that produces a value: writes it through `out` and
    /// returns [`Status::Ok`], or reports the failure through `error`.
    ///
    /// This is the tail every fallible call that hands something back shares,
    /// once its arguments have been checked and the work has run.
    pub fn complete<T>(out: &mut MaybeUninit<T>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>, result: Result<T, Error>) -> Status {
        match result {
            Ok(value) => {
                out.write(value);
                Status::Ok
            }
            Err(failure) => Self::fail(error, &failure),
        }
    }

    /// Finishes a call that produces nothing: returns [`Status::Ok`], or
    /// reports the failure through `error`.
    pub fn conclude(error: Option<&mut MaybeUninit<*mut ErrorHandle>>, result: Result<(), Error>) -> Status {
        match result {
            Ok(()) => Status::Ok,
            Err(failure) => Self::fail(error, &failure),
        }
    }
}

/// Releases an [`ErrorHandle`].
///
/// # Safety
///
/// `error` must come from an `error` out parameter and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_free(error: *mut ErrorHandle) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `error` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(error) }
    })
}

/// What kind of failure `error` was.
///
/// A null `error` reads as [`Status::Invalid`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_error_status(error: Option<&ErrorHandle>) -> Status {
    crate::ffi::Guard::run(move || {
        match error {
            Some(error) => error.status,
            None => Status::Invalid,
        }
    })
}

/// What went wrong, borrowed from `error` and valid until it is freed.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_error_message(error: Option<&ErrorHandle>) -> Slice {
    crate::ffi::Guard::run(move || {
        match error {
            Some(error) => Slice::text(&error.message),
            None => Slice::ABSENT,
        }
    })
}

/// The stream that failed, or `-1` when the failure names none.
///
/// Only a [`Status::Stream`] failure names one; everything else took the whole
/// connection with it. This is the stream identifier a message carries, so it
/// matches what `soyokaze_message_stream_id` reports.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_error_stream_id(error: Option<&ErrorHandle>) -> i64 {
    crate::ffi::Guard::run(move || {
        match error.and_then(|error| error.stream_id) {
            Some(stream_id) => stream_id.0 as i64,
            None => -1,
        }
    })
}

/// The protocol error code the stream was reset with, or `-1` when there is
/// none.
///
/// Reads as the HTTP/2 or HTTP/3 error code, whichever version raised it.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_error_code(error: Option<&ErrorHandle>) -> i64 {
    crate::ffi::Guard::run(move || {
        match error.and_then(|error| error.code) {
            Some(code) => code as i64,
            None => -1,
        }
    })
}

/// A fixed description of `status`, for a caller that has no [`ErrorHandle`].
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_status_message(status: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(Status::from_code(status).map(|status| status.message()))
    })
}

/// Builds an [`ErrorHandle`] for a status and the reason that goes with it.
///
/// For a caller that raises a failure of its own — a request handler refusing
/// a message, most of all — and wants it to read exactly like one the crate
/// raised. A [`Status::Stream`] built this way names stream zero and code
/// zero; [`soyokaze_error_stream`] names them properly.
///
/// # Safety
///
/// `reason` must either be null or point to `reason_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_new(status: i32, reason: *const u8, reason_len: usize) -> *mut ErrorHandle {
    crate::ffi::Guard::run(move || {
        let Some(status) = Status::from_code(status) else {
            return std::ptr::null_mut();
        };

        // SAFETY: the caller promises `reason` is null or points to `reason_len`
        // readable octets, which outlive this call.
        let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or_default().to_owned();
        Box::into_raw(Box::new(ErrorHandle::new(&ErrorHandle::build(status, reason))))
    })
}

/// Builds an [`ErrorHandle`] for one stream that failed.
///
/// The connection itself stays usable; `code` is the HTTP/2 or HTTP/3 error
/// code the stream is reset with.
///
/// # Safety
///
/// As [`soyokaze_error_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_stream(stream_id: u64, code: u64, reason: *const u8, reason_len: usize) -> *mut ErrorHandle {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `reason` is null or points to `reason_len`
        // readable octets, which outlive this call.
        let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or_default();
        Box::into_raw(Box::new(ErrorHandle::new(&Error::stream(crate::types::StreamID(stream_id), code, reason))))
    })
}

/// Narrows a connection-wide failure to one stream, consuming `error`.
///
/// A [`Status::Protocol`] or [`Status::Limit`] failure becomes a
/// [`Status::Stream`] one, so the stream is reset instead of the connection;
/// everything else comes back unchanged, because it is not something one
/// stream can absorb. `error` must not be freed afterwards.
///
/// # Safety
///
/// `error` must come from an `error` out parameter or one of the constructors
/// here, and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_on_stream(error: *mut ErrorHandle, stream_id: u64, code: u64) -> *mut ErrorHandle {
    crate::ffi::Guard::run(move || {
        if error.is_null() {
            return std::ptr::null_mut();
        }

        // SAFETY: `error` is not null, and the caller promises it is a live handle
        // from `Box::into_raw`, which it hands over here.
        let handle = *unsafe { Box::from_raw(error) };
        let narrowed = ErrorHandle::build(handle.status, handle.reason).on_stream(crate::types::StreamID(stream_id), code);

        Box::into_raw(Box::new(ErrorHandle::new(&narrowed)))
    })
}

/// What went wrong without the prefix the message carries, borrowed from
/// `error`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_error_reason(error: Option<&ErrorHandle>) -> Slice {
    crate::ffi::Guard::run(move || {
        match error {
            Some(error) => Slice::text(&error.reason),
            None => Slice::ABSENT,
        }
    })
}

/// Builds an [`ErrorHandle`] for a TLS failure.
///
/// # Safety
///
/// As [`soyokaze_error_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_tls(reason: *const u8, reason_len: usize) -> *mut ErrorHandle {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `reason` is null or points to `reason_len`
        // readable octets, which outlive this call.
        let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or_default();
        Box::into_raw(Box::new(ErrorHandle::new(&Error::tls(reason))))
    })
}

/// Builds an [`ErrorHandle`] for a failure from the QUIC layer.
///
/// QUIC failures read as [`Status::IO`], since what they mean to a caller is
/// that the transport underneath gave way.
///
/// # Safety
///
/// As [`soyokaze_error_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_error_quic(reason: *const u8, reason_len: usize) -> *mut ErrorHandle {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `reason` is null or points to `reason_len`
        // readable octets, which outlive this call.
        let reason = unsafe { Slice::borrow_text(reason, reason_len) }.unwrap_or_default();
        Box::into_raw(Box::new(ErrorHandle::new(&Error::quic(reason))))
    })
}
