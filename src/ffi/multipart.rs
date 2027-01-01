//! Forms and `multipart/*` bodies, from C: [`soyokaze_message_form`] reads
//! a request's form whole, and [`MultipartParser`] reads a `multipart` body
//! as it arrives.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Runtime, Slice};
use crate::multipart::{Form, MultipartEvent, MultipartParser};
use crate::types::{Headers, Message, Request};

/// The ceilings a form or a `multipart` body is read under:
/// [`MultipartLimits`](crate::multipart::MultipartLimits), field for field.
/// Zero takes each field's default.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MultipartLimits {
    /// The most parts, or `urlencoded` fields, taken. Zero takes 128.
    pub max_parts: u32,
    /// In octets, the longest field section of one part. Zero takes 8 KiB.
    pub max_header_size: u32,
    /// In octets, the most content one part may carry. Zero takes 16 MiB.
    pub max_part_size: u64,
    /// In octets, the most the whole body may carry. Zero takes 64 MiB.
    pub max_size: u64,
}

impl crate::ffi::Fallback for MultipartLimits {
    fn fallback() -> Self {
        Self::default()
    }
}

impl MultipartLimits {
    /// The limits this stands for.
    pub fn parse(&self) -> crate::multipart::MultipartLimits {
        let defaults = crate::multipart::MultipartLimits::default();
        crate::multipart::MultipartLimits {
            max_parts: if self.max_parts == 0 { defaults.max_parts } else { self.max_parts },
            max_header_size: if self.max_header_size == 0 { defaults.max_header_size } else { self.max_header_size },
            max_part_size: if self.max_part_size == 0 { defaults.max_part_size } else { self.max_part_size },
            max_size: if self.max_size == 0 { defaults.max_size } else { self.max_size },
        }
    }

    /// The limits an optional argument stands for.
    pub fn of(limits: Option<&Self>) -> crate::multipart::MultipartLimits {
        limits.copied().unwrap_or_default().parse()
    }
}

/// The default [`MultipartLimits`], written out.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_multipart_limits_default() -> MultipartLimits {
    crate::ffi::Guard::run(move || {
        let defaults = crate::multipart::MultipartLimits::default();
        MultipartLimits {
            max_parts: defaults.max_parts,
            max_header_size: defaults.max_header_size,
            max_part_size: defaults.max_part_size,
            max_size: defaults.max_size,
        }
    })
}

/// Reads the form a request carries, `application/x-www-form-urlencoded` or
/// `multipart/form-data`: [`Request::form`]. The body is read, and gone
/// from `message`, once this returns.
///
/// # Safety
///
/// `runtime` and `message` must be handles that have not been freed,
/// `limits` must be null or readable, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_message_form(
    runtime: Option<&Runtime>,
    message: Option<&mut Message>,
    limits: Option<&MultipartLimits>,
    out: Option<&mut MaybeUninit<*mut Form>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(runtime), Some(message), Some(out)) = (runtime, message, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // Checked before the message is taken apart, so a refusal leaves it
        // as it was.
        if message.method.is_none() || message.target.is_none() {
            return ErrorHandle::refuse_with(error, Status::Invalid, "the message is not a request");
        }

        let taken = std::mem::replace(message, Message::new(message.version));
        let stream_id = taken.stream_id;
        let mut request = match Request::try_from(taken) {
            Ok(request) => request,
            Err(failure) => return ErrorHandle::fail(error, &failure),
        };

        let limits = MultipartLimits::of(limits);
        let result = runtime.block_on(request.form(&limits));

        let mut restored = Message::from(request);
        restored.stream_id = stream_id;
        *message = restored;

        ErrorHandle::complete(out, error, result.map(|form| Box::into_raw(Box::new(form))))
    })
}

/// Reads an `application/x-www-form-urlencoded` body held in memory:
/// [`Form::urlencoded`].
///
/// # Safety
///
/// `data` must point to `data_len` readable octets, `limits` must be null
/// or readable, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_urlencoded(
    data: *const u8,
    data_len: usize,
    limits: Option<&MultipartLimits>,
    out: Option<&mut MaybeUninit<*mut Form>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, Form::urlencoded(data, &MultipartLimits::of(limits)).map(|form| Box::into_raw(Box::new(form))))
    })
}

/// Reads a `multipart/form-data` body held in memory: [`Form::multipart`].
///
/// # Safety
///
/// `boundary` and `data` must point to their stated number of readable
/// octets, `limits` must be null or readable, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_multipart(
    boundary: *const u8,
    boundary_len: usize,
    data: *const u8,
    data_len: usize,
    limits: Option<&MultipartLimits>,
    out: Option<&mut MaybeUninit<*mut Form>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises each is null or points to its stated
        // number of readable octets.
        let (Some(boundary), Some(data)) = (unsafe { Slice::borrow_text(boundary, boundary_len) }, unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, Form::multipart(boundary, data, &MultipartLimits::of(limits)).map(|form| Box::into_raw(Box::new(form))))
    })
}

/// Releases a [`Form`].
///
/// # Safety
///
/// `form` must come from one of the form calls and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_form_free(form: *mut Form) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `form` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(form) }
    })
}

/// How many fields the form holds, in the order they came.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_form_count(form: Option<&Form>) -> usize {
    crate::ffi::Guard::run(move || form.map_or(0, |form| form.fields.len()))
}

/// One property of field `index`, lent by the handle: `0` for its name, `1`
/// for its file name, `2` for its `Content-Type` and `3` for its value.
/// Absent when the field does not carry it, or past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_form_field(form: Option<&Form>, index: usize, property: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        let Some(field) = form.and_then(|form| form.fields.get(index)) else {
            return Slice::ABSENT;
        };

        match property {
            0 => Slice::text(&field.name),
            1 => Slice::maybe(field.filename.as_deref()),
            2 => Slice::maybe(field.content_type.as_deref()),
            3 => Slice::new(&field.value),
            _ => Slice::ABSENT,
        }
    })
}

/// What [`soyokaze_multipart_parser_next_event`] found.
#[repr(C)]
pub struct MultipartEventOut {
    /// `0` when nothing is ready until more is pushed, `1` when a part
    /// begins, `2` for a piece of its content, `3` when it ends, and `4` at
    /// the closing delimiter.
    pub kind: i32,
    /// The part's field section, owned by the caller, for `1`; null
    /// otherwise.
    pub headers: *mut Headers,
    /// The piece, owned by the caller, for `2`; empty otherwise.
    pub data: Buffer,
}

/// A parser for a `multipart` body delimited by `boundary`:
/// [`MultipartParser::new`].
///
/// # Safety
///
/// `boundary` must point to `boundary_len` readable octets, `limits` must
/// be null or readable, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_multipart_parser_new(
    boundary: *const u8,
    boundary_len: usize,
    limits: Option<&MultipartLimits>,
    out: Option<&mut MaybeUninit<*mut MultipartParser>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `boundary` is null or points to
        // `boundary_len` readable octets.
        let Some(boundary) = (unsafe { Slice::borrow_text(boundary, boundary_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::complete(out, error, MultipartParser::new(boundary, MultipartLimits::of(limits)).map(|parser| Box::into_raw(Box::new(parser))))
    })
}

/// The boundary a `Content-Type` value names for `multipart/<subtype>`, as
/// [`MultipartParser::boundary`] finds it, owned by the caller; empty when
/// it names none or is another type.
///
/// # Safety
///
/// `content_type` and `subtype` must point to their stated number of
/// readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_multipart_boundary(content_type: *const u8, content_type_len: usize, subtype: *const u8, subtype_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises each is null or points to its stated
        // number of readable octets.
        let (Some(content_type), Some(subtype)) =
            (unsafe { Slice::borrow_text(content_type, content_type_len) }, unsafe { Slice::borrow_text(subtype, subtype_len) })
        else {
            return Buffer::EMPTY;
        };

        MultipartParser::boundary(content_type, subtype).map_or(Buffer::EMPTY, |boundary| Buffer::new(boundary.into_bytes()))
    })
}

/// Releases a [`MultipartParser`].
///
/// # Safety
///
/// `parser` must come from [`soyokaze_multipart_parser_new`] and not have
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_multipart_parser_free(parser: *mut MultipartParser) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `parser` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(parser) }
    })
}

/// Feeds the next octets of the body: [`MultipartParser::push`].
///
/// # Safety
///
/// `data` must point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_multipart_parser_push(
    parser: Option<&mut MultipartParser>,
    data: *const u8,
    data_len: usize,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets.
        let (Some(parser), Some(data)) = (parser, unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::conclude(error, parser.push(data))
    })
}

/// Says the body has ended: [`MultipartParser::finish`].
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_multipart_parser_finish(parser: Option<&mut MultipartParser>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(parser) = parser else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        ErrorHandle::conclude(error, parser.finish())
    })
}

/// Takes what the parser found next: [`MultipartParser::next_event`].
///
/// # Safety
///
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_multipart_parser_next_event(
    parser: Option<&mut MultipartParser>,
    out: Option<&mut MaybeUninit<MultipartEventOut>>,
    error: Option<&mut MaybeUninit<*mut ErrorHandle>>,
) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(parser), Some(out)) = (parser, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let event = match parser.next_event() {
            Ok(event) => event,
            Err(failure) => return ErrorHandle::fail(error, &failure),
        };

        let (kind, headers, data) = match event {
            None => (0, std::ptr::null_mut(), Buffer::EMPTY),
            Some(MultipartEvent::Part(headers)) => (1, Box::into_raw(Box::new(headers)), Buffer::EMPTY),
            Some(MultipartEvent::Data(piece)) => (2, std::ptr::null_mut(), Buffer::of(piece)),
            Some(MultipartEvent::PartEnd) => (3, std::ptr::null_mut(), Buffer::EMPTY),
            Some(MultipartEvent::End) => (4, std::ptr::null_mut(), Buffer::EMPTY),
        };

        out.write(MultipartEventOut { kind, headers, data });
        Status::Ok
    })
}
