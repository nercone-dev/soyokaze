//! `--xattr`: the extended attributes curl writes on a downloaded file
//! (`user.xdg.origin.url`, `user.mime_type`).

/// Writing extended attributes.
pub struct XAttr;

impl XAttr {
    /// Sets `name` to `value` on the file at `path`, quietly doing nothing
    /// where the platform or file system has no extended attributes.
    pub fn write(path: &str, name: &str, value: &str) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let (Ok(path), Ok(name)) = (std::ffi::CString::new(path), std::ffi::CString::new(name)) else { return };
            #[cfg(target_os = "linux")]
            // SAFETY: both strings are NUL-terminated and live across the
            // call, and the value pointer and length describe `value`.
            let result = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
            #[cfg(target_os = "macos")]
            // SAFETY: as above; position 0 and no options is a plain write.
            let result = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0, 0) };
            if result != 0 {
                crate::report::Report::warn(&format!("setting extended attributes on {} failed", path.to_string_lossy()));
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (path, name, value);
        }
    }
}
