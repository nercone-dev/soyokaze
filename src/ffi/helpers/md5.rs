//! MD5 (RFC 1321), from C.
//!
//! Provided because HTTP Digest authentication still names it, as
//! [`crate::helpers::md5`] notes; it is not collision resistant and is no
//! hash to build anything new on.
//!
//! [`soyokaze_md5`] hashes an input in one call, and [`MD5`] is the same hash
//! driven a block at a time, for an input that does not sit in memory whole.

use std::mem::MaybeUninit;

use crate::ffi::{Buffer, Slice};

pub use crate::helpers::md5::MD5;

/// How many octets one compression block holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_md5_block_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::md5::BLOCK_SIZE
    })
}

/// How many octets a digest is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_md5_digest_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::md5::DIGEST_SIZE
    })
}

/// The four words the state starts at. Always four words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_md5_initial_state() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::md5::INITIAL_STATE.as_ptr()
    })
}

/// The 64 round constants. Always 64 words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_md5_constants() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::md5::CONSTANTS.as_ptr()
    })
}

/// The MD5 digest of `data`, owned by the caller. Always 16 octets.
///
/// A null `data` hashes the empty input.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_md5(data: *const u8, data_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Buffer::new(crate::helpers::md5::MD5::digest(data).to_vec())
    })
}

/// Builds a [`MD5`] with nothing fed in yet.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_md5_new() -> *mut MD5 {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(MD5::new()))
    })
}

/// Releases a [`MD5`].
///
/// # Safety
///
/// `hash` must come from [`soyokaze_md5_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_md5_free(hash: *mut MD5) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `hash` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(hash) }
    })
}

/// Feeds octets in, returning whether the arguments were usable.
///
/// # Safety
///
/// `hash` must either be null or be a handle that has not been freed, and
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_md5_update(hash: Option<&mut MD5>, data: *const u8, data_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let (Some(hash), Some(data)) = (hash, unsafe { Slice::borrow(data, data_len) }) else {
            return false;
        };

        hash.update(data);
        true
    })
}

/// Runs one compression block through the state.
///
/// The block must be exactly [`soyokaze_md5_block_size`] octets. This moves
/// the state on without counting the octets towards the length the padding
/// carries, so a caller driving the hash by hand counts them itself; feeding
/// the same octets through [`soyokaze_md5_update`] is what an ordinary caller
/// wants.
///
/// # Safety
///
/// `hash` must either be null or be a handle that has not been freed, and
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_md5_compress(hash: Option<&mut MD5>, block: *const u8, block_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let (Some(hash), Some(block)) = (hash, unsafe { Slice::borrow(block, block_len) }) else {
            return false;
        };

        let Ok(block) = <&[u8; crate::helpers::md5::BLOCK_SIZE]>::try_from(block) else {
            return false;
        };

        hash.compress(block);
        true
    })
}

/// Finishes the hash and releases it, writing the digest through `out`.
///
/// Consumes `hash`, which must not be freed afterwards. The digest is always
/// 16 octets, owned by the caller.
///
/// # Safety
///
/// `hash` must come from [`soyokaze_md5_new`] and not have been freed, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_md5_finish(hash: *mut MD5, out: Option<&mut MaybeUninit<Buffer>>) -> bool {
    crate::ffi::Guard::run(move || {
        if hash.is_null() {
            return false;
        }

        // SAFETY: `hash` is not null, and the caller promises it is a live handle
        // from `Box::into_raw`, which it hands over here.
        let digest = unsafe { Box::from_raw(hash) }.finish();

        if let Some(out) = out {
            out.write(Buffer::new(digest.to_vec()));
        }

        true
    })
}
