//! Cryptographically secure random octets.
//!
//! [`Random`] is the one place the crate asks for randomness: WebSocket
//! masking keys and handshake nonces, and the names of private directories.
//! With the `tls` feature the octets come from BoringSSL, which every TLS
//! handshake already relies on; without it they come from the operating
//! system directly.

/// A source of cryptographically secure random octets.
pub struct Random;

impl Random {
    /// The most `getentropy` hands out in one call.
    #[cfg(all(not(feature = "tls"), any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "freebsd", target_os = "openbsd")))]
    const ENTROPY_CHUNK: usize = 256;

    /// Fills `out` with cryptographically secure random octets.
    ///
    /// # Errors
    ///
    /// Returns an error when no source of randomness can be reached. Without
    /// the `tls` feature that is always the case on a system other than Unix,
    /// which this reads randomness from only through BoringSSL.
    pub fn fill(out: &mut [u8]) -> std::io::Result<()> {
        #[cfg(feature = "tls")]
        return boring::rand::rand_bytes(out).map_err(|_| std::io::Error::other("BoringSSL has no source of randomness"));

        #[cfg(all(
            not(feature = "tls"),
            any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "freebsd", target_os = "openbsd")
        ))]
        {
            for chunk in out.chunks_mut(Self::ENTROPY_CHUNK) {
                // SAFETY: `chunk` is writable for its whole length, which is
                // what is passed, and is no longer than `getentropy` takes.
                if unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            Ok(())
        }

        #[cfg(all(
            not(feature = "tls"),
            unix,
            not(any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "freebsd", target_os = "openbsd"))
        ))]
        {
            use std::io::Read;

            std::fs::File::open("/dev/urandom")?.read_exact(out)
        }

        #[cfg(all(not(feature = "tls"), not(unix)))]
        {
            let _ = out;
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no source of randomness without the `tls` feature on this system"))
        }
    }
}
