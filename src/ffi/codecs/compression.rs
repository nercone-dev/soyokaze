//! Content codings, from C.
//!
//! The codings a message body may be carried in, as
//! [`crate::codecs::compression`] implements them. Every piece the Rust
//! module offers crosses: the tokens either way, the preference order, the
//! field value this end advertises, what an `Accept-Encoding` permits and what
//! a `Content-Encoding` applied, and the encoder and decoder themselves.
//!
//! A coding crosses as its own code, and `-1` stands for "no coding" wherever
//! one may be absent.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::codecs::compression::{Coding, Compression};
use crate::codecs::compression::EncoderSettings as RustEncoderSettings;
use crate::types::Headers;

impl Compression {
    /// The coding a `soyokaze_compression_t` names, or `None` when it names
    /// none.
    ///
    /// The one place a code from C becomes a [`Compression`], so that every
    /// entry point refuses the same set and a coding added to the enum is
    /// reachable from C without another arm being written by hand.
    pub fn from_code(code: i32) -> Option<Self> {
        let codings = std::iter::once(Self::Auto).chain(Self::CODINGS.iter().copied());
        codings.into_iter().find(|compression| *compression as i32 == code)
    }
}

/// The coding's token, as `Content-Encoding` spells it.
///
/// Empty for `SOYOKAZE_COMPRESSION_AUTO`, which names no coding, and for a
/// code that names none at all. Borrowed from the library and valid for its
/// lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_name(compression: i32) -> Slice {
    crate::ffi::Guard::run(move || {
        match Compression::from_code(compression) {
            Some(compression) => Slice::text(compression.as_str()),
            None => Slice::text(""),
        }
    })
}

/// The coding a token names, ignoring case, or `-1` when it names none.
///
/// Never answers `SOYOKAZE_COMPRESSION_AUTO`.
///
/// # Safety
///
/// `token` must either be null or point to `token_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_parse(token: *const u8, token_len: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `token` is null or points to `token_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(token, token_len) }.and_then(Compression::parse) {
            Some(compression) => compression as i32,
            None => -1,
        }
    })
}

/// How many codings name something, which is what
/// [`soyokaze_compression_coding`] indexes.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_count() -> usize {
    crate::ffi::Guard::run(move || {
        Compression::CODINGS.len()
    })
}

/// The coding at `index` in preference order, or `-1` past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_coding(index: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        match Compression::CODINGS.get(index) {
            Some(compression) => *compression as i32,
            None => -1,
        }
    })
}

/// The `Accept-Encoding` value naming every coding this library decodes.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_accepted_field() -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::text(Compression::ACCEPTED)
    })
}

/// The best coding a field section's `Accept-Encoding` permits, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_accepted(headers: Option<&Headers>) -> i32 {
    crate::ffi::Guard::run(move || {
        let Some(headers) = headers else {
            return -1;
        };

        match Compression::accepted(headers.get_all("accept-encoding")) {
            Some(compression) => compression as i32,
            None => -1,
        }
    })
}

/// The coding a field section's `Content-Encoding` applied, or `-1`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_applied(headers: Option<&Headers>) -> i32 {
    crate::ffi::Guard::run(move || {
        let Some(headers) = headers else {
            return -1;
        };

        match Compression::applied(headers.get_all("content-encoding")) {
            Some(compression) => compression as i32,
            None => -1,
        }
    })
}

/// Whether a field section's `Content-Encoding` says the body is coded at all.
///
/// Answers true for a coding this library does not implement.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_compression_encoded(headers: Option<&Headers>) -> bool {
    crate::ffi::Guard::run(move || {
        match headers {
            Some(headers) => Compression::encoded(headers.get_all("content-encoding")),
            None => false,
        }
    })
}

/// The quality one entry of a coding list carries, or `-1` when it is unreadable.
///
/// An entry with no `q` parameter is fully acceptable and reads as 1.
///
/// # Safety
///
/// `entry` must either be null or point to `entry_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_quality(entry: *const u8, entry_len: usize) -> f32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `entry` is null or points to `entry_len`
        // readable octets, which outlive this call.
        match unsafe { Slice::borrow_text(entry, entry_len) } {
            Some(entry) => Coding::parse(entry).quality,
            None => -1.0,
        }
    })
}

/// The quality a `qvalue` text names, or `-1` for anything outside the
/// grammar RFC 9110 §12.4.2 gives it.
///
/// This reads the quality on its own; [`soyokaze_compression_quality`] reads
/// the one a whole list entry carries.
///
/// # Safety
///
/// `text` must either be null or point to `text_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_qvalue(text: *const u8, text_len: usize) -> f32 {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `text` is null or points to `text_len`
        // readable octets, which outlive this call.
        unsafe { Slice::borrow_text(text, text_len) }.and_then(Coding::qvalue).unwrap_or(-1.0)
    })
}

/// How hard, and with how much memory, each codec encodes: the C half of
/// [`EncoderSettings`](crate::codecs::compression::EncoderSettings).
///
/// As every configuration struct, zero takes the default. A negative quality
/// or level is the Rust zero (brotli quality 0, gzip and deflate level 0,
/// stored), and a negative zstd level is one of zstd's fast levels, as in
/// Rust.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EncoderSettings {
    /// The zstd level; zero takes 3.
    pub zstd_level: i32,
    /// The brotli quality, 0 to 11; zero takes 5, negative is 0.
    pub brotli_quality: i32,
    /// The base-2 logarithm of the brotli window, 10 to 24; zero takes 22.
    pub brotli_window: i32,
    /// The gzip and deflate level, 0 to 9; zero takes 6, negative is 0.
    pub deflate_level: i32,
}

impl EncoderSettings {
    /// The Rust value a C quality, window or level stands for: zero takes
    /// `default`, a negative one is the Rust zero, and anything else is
    /// itself.
    pub fn level(value: i32, default: u32) -> u32 {
        match value {
            0 => default,
            ..0 => 0,
            value => value.unsigned_abs(),
        }
    }

    /// The C number for a Rust quality, window or level, so that
    /// [`EncoderSettings::level`] reads it back: the Rust zero is written as
    /// `-1`, and a value past `i32` as `i32::MAX`.
    pub fn build_level(value: u32) -> i32 {
        match value {
            0 => -1,
            value => i32::try_from(value).unwrap_or(i32::MAX),
        }
    }

    /// The [`EncoderSettings`](RustEncoderSettings) this stands for, taking
    /// a zero field from `defaults`.
    pub fn parse_with(&self, defaults: &RustEncoderSettings) -> RustEncoderSettings {
        RustEncoderSettings {
            zstd_level: if self.zstd_level == 0 { defaults.zstd_level } else { self.zstd_level },
            brotli_quality: Self::level(self.brotli_quality, defaults.brotli_quality),
            brotli_window: Self::level(self.brotli_window, defaults.brotli_window),
            deflate_level: Self::level(self.deflate_level, defaults.deflate_level),
        }
    }

    /// The C half of `settings`.
    pub fn build(settings: &RustEncoderSettings) -> Self {
        Self {
            zstd_level: settings.zstd_level,
            brotli_quality: Self::build_level(settings.brotli_quality),
            brotli_window: Self::build_level(settings.brotli_window),
            deflate_level: Self::build_level(settings.deflate_level),
        }
    }
}

/// The settings a coding is encoded with when nothing says otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_encoder_settings_default() -> EncoderSettings {
    crate::ffi::Guard::run(move || {
        EncoderSettings::build(&RustEncoderSettings::default())
    })
}

/// The settings for small memory:
/// [`EncoderSettings::compact`](crate::codecs::compression::EncoderSettings::compact).
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_encoder_settings_compact() -> EncoderSettings {
    crate::ffi::Guard::run(move || {
        EncoderSettings::build(&RustEncoderSettings::compact())
    })
}

/// Encodes octets in `compression` through `out`.
///
/// Refuses `SOYOKAZE_COMPRESSION_AUTO`, which names no coding to encode in.
/// Free the result with [`soyokaze_buffer_free`].
///
/// [`soyokaze_buffer_free`]: crate::ffi::soyokaze_buffer_free
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out` and `error` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_encode(compression: i32, data: *const u8, data_len: usize, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let (Some(compression), Some(data)) = (Compression::from_code(compression), unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match compression.encode(data) {
            Ok(encoded) => {
                if let Some(out) = out {
                    out.write(Buffer::new(encoded.to_vec()));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure.into()),
        }
    })
}

/// [`soyokaze_compression_encode`] with `settings`; null takes the default
/// settings.
///
/// # Safety
///
/// As [`soyokaze_compression_encode`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_encode_with(compression: i32, data: *const u8, data_len: usize, settings: Option<&EncoderSettings>, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let (Some(compression), Some(data)) = (Compression::from_code(compression), unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let defaults = RustEncoderSettings::default();
        let settings = settings.map_or(defaults, |settings| settings.parse_with(&defaults));

        match compression.encode_with(data, &settings) {
            Ok(encoded) => {
                if let Some(out) = out {
                    out.write(Buffer::new(encoded.to_vec()));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure.into()),
        }
    })
}

/// Decodes octets from `compression` through `out`, producing at most `max`.
///
/// Passing `max` is [`Status::Limit`] and produces nothing.
///
/// # Safety
///
/// As [`soyokaze_compression_encode`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_compression_decode(compression: i32, data: *const u8, data_len: usize, max: u64, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let (Some(compression), Some(data)) = (Compression::from_code(compression), unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        match compression.decode(data, max) {
            Ok(decoded) => {
                if let Some(out) = out {
                    out.write(Buffer::new(decoded.to_vec()));
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure.into()),
        }
    })
}
