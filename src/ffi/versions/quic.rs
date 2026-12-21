//! The seam QUIC is consumed through, from C.
//!
//! What HTTP/3 needs of QUIC and nothing more: the variable-length integer
//! every HTTP/3 and QPACK field is written as, how stream identifiers are
//! numbered, and what a completed handshake settled on. The transport itself
//! is driven by the crate, so nothing here opens a connection.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::types::{Role, Version};
use crate::versions::quic::{QUICStreamID, Varint};

/// The largest value a QUIC variable-length integer can hold.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_varint_maximum() -> u64 {
    crate::ffi::Guard::run(move || {
        Varint::MAXIMUM
    })
}

/// The most octets a QUIC variable-length integer takes.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_varint_max_size() -> usize {
    crate::ffi::Guard::run(move || {
        Varint::MAX_SIZE
    })
}

/// How many octets a value takes when it is written out.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_varint_len(value: u64) -> usize {
    crate::ffi::Guard::run(move || {
        Varint::len(value)
    })
}

/// Encodes a variable-length integer, owned by the caller.
///
/// Empty when `value` is past [`soyokaze_varint_maximum`]: the two high bits
/// carry the length, so a larger value cannot be written out at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_varint_encode(value: u64) -> Buffer {
    crate::ffi::Guard::run(move || {
        if value > Varint::MAXIMUM {
            return Buffer::EMPTY;
        }

        let mut out = Vec::with_capacity(Varint::len(value));
        Varint::encode(&mut out, value);
        Buffer::new(out)
    })
}

/// Decodes a variable-length integer, writing the value through `out` and how
/// many octets it took through `read`.
///
/// Returns whether a whole integer was there. A truncated one reads nothing
/// and takes no octets.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets, and
/// `out` and `read` must either be null or be
/// writable. `out` and `read` stay raw pointers: `uint64_t` and `size_t` are
/// one C type on LP64 platforms such as Linux, so C may pass the same pointer
/// for both, which two `&mut` references may not be. Should it, `read` wins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_varint_decode(data: *const u8, data_len: usize, out: *mut u64, read: *mut usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        let (consumed, value) = Varint::decode(data);

        if consumed == 0 {
            return false;
        }

        if !out.is_null() {
            // SAFETY: not null, and the caller promises it is writable.
            unsafe { out.write(value) };
        }

        if !read.is_null() {
            // SAFETY: not null, and the caller promises it is writable.
            unsafe { read.write(consumed) };
        }

        true
    })
}

/// Reads a payload that must be exactly one variable-length integer.
///
/// `name` is what the failure calls the frame, so a caller reads which frame
/// was malformed rather than that one was.
///
/// # Safety
///
/// `payload` and `name` must either be null or point to their stated number of
/// readable octets, and `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_varint_only(payload: *const u8, payload_len: usize, name: *const u8, name_len: usize, out: Option<&mut MaybeUninit<u64>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `name` is null or points to `name_len`
        // readable octets, which outlive this call.
        let Some(name) = (unsafe { Slice::borrow_text(name, name_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `payload` is null or points to `payload_len`
        // readable octets, which outlive this call.
        let payload = unsafe { Slice::borrow(payload, payload_len) }.unwrap_or_default();

        match Varint::only(payload, name) {
            Ok(value) => {
                if let Some(out) = out {
                    out.write(value);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// How far apart two stream identifiers of the same kind are.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_step() -> u64 {
    crate::ffi::Guard::run(move || {
        QUICStreamID::STEP
    })
}

/// Whether a stream identifier names a bidirectional stream.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_is_bidi(stream_id: u64) -> bool {
    crate::ffi::Guard::run(move || {
        QUICStreamID::is_bidi(stream_id)
    })
}

/// Whether a stream identifier names a unidirectional stream.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_is_uni(stream_id: u64) -> bool {
    crate::ffi::Guard::run(move || {
        QUICStreamID::is_uni(stream_id)
    })
}

/// Whether a stream identifier names one the client opened.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_client_initiated(stream_id: u64) -> bool {
    crate::ffi::Guard::run(move || {
        QUICStreamID::client_initiated(stream_id)
    })
}

/// The first bidirectional stream a role may open.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_first_bidi(role: i32) -> u64 {
    crate::ffi::Guard::run(move || {
        let Some(role) = Role::from_code(role) else {
            return u64::MAX;
        };

        QUICStreamID::first_bidi(role)
    })
}

/// The first unidirectional stream a role may open.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_stream_first_uni(role: i32) -> u64 {
    crate::ffi::Guard::run(move || {
        let Some(role) = Role::from_code(role) else {
            return u64::MAX;
        };

        QUICStreamID::first_uni(role)
    })
}

/// The version a QUIC handshake's ALPN identifier settles on.
///
/// A null or empty `alpn` stands for a handshake that agreed on nothing,
/// which fails with [`Status::Version`]: unlike `soyokaze_alpn_negotiated`
/// over TLS, there is no HTTP/1.x to fall back to, since RFC 9001 §8.1
/// requires a QUIC handshake to settle on an application protocol. So does
/// one that settled on a version that does not run over QUIC. A null
/// `versions` is the empty list.
///
/// # Safety
///
/// `alpn` must either be null or point to `alpn_len` readable octets, and
/// `versions` must either be null or point to `count` readable versions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_quic_handshake_negotiated(alpn: *const u8, alpn_len: usize, versions: *const i32, count: usize, out: Option<&mut MaybeUninit<Version>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        // SAFETY: the caller promises `versions` is null or points to `count`
        // readable `i32`s that outlive this call.
        let Some(versions) = (unsafe { Version::read_all(versions, count) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `alpn` is null or points to `alpn_len`
        // readable octets, which outlive this call.
        let alpn = unsafe { Slice::borrow(alpn, alpn_len) }.unwrap_or_default().to_vec();
        let handshake = crate::versions::quic::QUICNegotiated { alpn, version: 0, peer_certificate: None };

        match handshake.negotiated(&versions) {
            Ok(version) => {
                if let Some(out) = out {
                    out.write(version);
                }

                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// What a completed QUIC handshake reports as its security.
///
/// QUIC always carries TLS 1.3, but the QUIC stack does not hand its session
/// out, so the cipher suite and group are left unsettled.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_quic_handshake_security(quic_version: u32) -> crate::ffi::tls::Security {
    crate::ffi::Guard::run(move || {
        let handshake = crate::versions::quic::QUICNegotiated { alpn: Vec::new(), version: quic_version, peer_certificate: None };
        crate::ffi::tls::Security::build(&handshake.security())
    })
}
