//! SHA-1, from C.
//!
//! Provided because the WebSocket handshake needs it, as
//! [`crate::helpers::sha1`] notes; it is not a general-purpose hash to build
//! anything new on.
//!
//! [`soyokaze_sha1`] hashes an input in one call, and [`SHA1`] is the same
//! hash driven a block at a time, for an input that does not sit in memory
//! whole.

use std::mem::MaybeUninit;

use crate::ffi::{Buffer, Slice};

pub use crate::helpers::sha1::SHA1;

/// How many octets one compression block holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha1_block_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha1::BLOCK_SIZE
    })
}

/// How many octets a digest is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha1_digest_size() -> usize {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha1::DIGEST_SIZE
    })
}

/// The five words the state starts at. Always five words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha1_initial_state() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha1::INITIAL_STATE.as_ptr()
    })
}

/// The four round constants. Always four words.
///
/// Borrowed from the library and valid for its lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha1_constants() -> *const u32 {
    crate::ffi::Guard::run(move || {
        crate::helpers::sha1::CONSTANTS.as_ptr()
    })
}

/// The SHA-1 digest of `data`, owned by the caller. Always 20 octets.
///
/// A null `data` hashes the empty input.
///
/// # Safety
///
/// `data` must either be null or point to `data_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha1(data: *const u8, data_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let data = unsafe { Slice::borrow(data, data_len) }.unwrap_or_default();
        Buffer::new(crate::helpers::sha1::SHA1::digest(data).to_vec())
    })
}

/// Builds a [`SHA1`] with nothing fed in yet.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_sha1_new() -> *mut SHA1 {
    crate::ffi::Guard::run(move || {
        Box::into_raw(Box::new(SHA1::new()))
    })
}

/// Releases a [`SHA1`].
///
/// # Safety
///
/// `hash` must come from [`soyokaze_sha1_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha1_free(hash: *mut SHA1) {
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
pub unsafe extern "C" fn soyokaze_sha1_update(hash: Option<&mut SHA1>, data: *const u8, data_len: usize) -> bool {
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
/// The block must be exactly [`soyokaze_sha1_block_size`] octets. This moves
/// the state on without counting the octets towards the length the padding
/// carries, so a caller driving the hash by hand counts them itself; feeding
/// the same octets through [`soyokaze_sha1_update`] is what an ordinary caller
/// wants.
///
/// # Safety
///
/// `hash` must either be null or be a handle that has not been freed, and
/// `block` must either be null or point to `block_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha1_compress(hash: Option<&mut SHA1>, block: *const u8, block_len: usize) -> bool {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `block` is null or points to `block_len`
        // readable octets, which outlive this call.
        let (Some(hash), Some(block)) = (hash, unsafe { Slice::borrow(block, block_len) }) else {
            return false;
        };

        let Ok(block) = <&[u8; crate::helpers::sha1::BLOCK_SIZE]>::try_from(block) else {
            return false;
        };

        hash.compress(block);
        true
    })
}

/// Finishes the hash and releases it, writing the digest through `out`.
///
/// Consumes `hash`, which must not be freed afterwards. The digest is always
/// 20 octets, owned by the caller.
///
/// # Safety
///
/// `hash` must come from [`soyokaze_sha1_new`] and not have been freed, and
/// `out` must either be null or be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_sha1_finish(hash: *mut SHA1, out: Option<&mut MaybeUninit<Buffer>>) -> bool {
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
