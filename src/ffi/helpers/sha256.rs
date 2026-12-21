//! SHA-256 (FIPS 180-4 §6.2), from C.
//!
//! [`soyokaze_sha256`] hashes an input in one call, and [`SHA256`] is the
//! same hash driven a block at a time, for an input that does not sit in
//! memory whole.

use std::mem::MaybeUninit;

use crate::ffi::{Buffer, Slice};

pub use crate::helpers::sha256::SHA256;

/// How many octets one compression block holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha256_block_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha256::BLOCK_SIZE
    })
}

/// How many octets a digest is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha256_digest_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha256::DIGEST_SIZE
    })
}

/// The eight words the state starts at. Always eight words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha256_initial_state() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha256::INITIAL_STATE.as_ptr()
    })
}

/// The 64 round constants. Always 64 words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha256_constants() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha256::CONSTANTS.as_ptr()
    })
}

/// The SHA-256 digest of `data`, owned by the caller. Always 32 octets.
///
/// A null `data` hashes the empty input.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha256(data: *const u8, data_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Buffer::new(crate::helpers::sha256::SHA256::digest(data).to_vec())
    })
}

/// Builds a [`SHA256`] with nothing fed in yet.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha256_new() -> *mut SHA256 {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(SHA256::new()))
    })
}

/// Releases a [`SHA256`].
///
/// # Safety
///
/// `hash` must come from [`soyokaze_sha256_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha256_free(hash: *mut SHA256) {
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
pub unsafe extern "C" fn soyokaze_sha256_update(hash: Option<&mut SHA256>, data: *const u8, data_len: usize) -> bool {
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
/// The block must be exactly [`soyokaze_sha256_block_size`] octets. This moves
/// the state on without counting the octets towards the length the padding
/// carries, so a caller driving the hash by hand counts them itself; feeding
/// the same octets through [`soyokaze_sha256_update`] is what an ordinary caller
/// wants.
///
/// # Safety
///
/// `hash` must either be null or be a handle that has not been freed, and
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha256_compress(hash: Option<&mut SHA256>, block: *const u8, block_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let (Some(hash), Some(block)) = (hash, unsafe { Slice::borrow(block, block_len) }) else {
            return false;
        };

        let Ok(block) = <&[u8; crate::helpers::sha256::BLOCK_SIZE]>::try_from(block) else {
            return false;
        };

        hash.compress(block);
        true
    })
}

/// Finishes the hash and releases it, writing the digest through `out`.
///
/// Consumes `hash`, which must not be freed afterwards. The digest is always
/// 32 octets, owned by the caller.
///
/// # Safety
///
/// `hash` must come from [`soyokaze_sha256_new`] and not have been freed, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha256_finish(hash: *mut SHA256, out: Option<&mut MaybeUninit<Buffer>>) -> bool {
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
