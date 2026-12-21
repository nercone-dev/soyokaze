//! The path a request is routed by.
//!
//! Routing on the path exactly as it was received would let `/%61dmin`
//! or `/public/../admin` slip past a route for `/admin` that an origin
//! server, which decodes and normalizes, would still serve as `/admin`. So
//! routes are matched against the path decoded and normalized once, here:
//! percent-decoded (RFC 3986 §2.1), then with dot segments removed
//! (§5.2.4). What cannot be decoded safely is refused rather than guessed
//! at: an invalid escape, a decoded NUL, octets that are not UTF-8, and a
//! `..` that climbs above the root.

/// Why a request target cannot be routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Not a path (`*`, an authority) nor an absolute URL with one.
    NotAPath,
    /// A `%` not followed by two hexadecimal digits.
    BadEscape,
    /// A NUL octet, encoded or not.
    Nul,
    /// The decoded octets are not UTF-8.
    NotUTF8,
    /// A `..` segment that would leave the root.
    AboveRoot,
}

/// A request target split into the raw path and query and the normalized
/// path routes match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestPath {
    /// The path as received (without the query), still encoded.
    pub raw: String,
    /// The query as received, without its `?`.
    pub query: Option<String>,
    /// The path decoded, with dot segments removed. Always begins with `/`.
    pub normalized: String,
}

impl RequestPath {
    /// Reads `target`, which is in origin form (`/a/b?c`) or absolute form
    /// (`http://host/a/b?c`, RFC 9112 §3.2.2).
    ///
    /// # Errors
    ///
    /// Returns which [`PathError`] the target has.
    pub fn parse(target: &str) -> Result<Self, PathError> {
        let origin_form = match target.find("://") {
            Some(index) if !target.starts_with('/') => {
                let after = &target[index + 3..];
                match after.find(['/', '?']) {
                    Some(start) if after[start..].starts_with('/') => &after[start..],
                    Some(start) => return Self::parse(&format!("/{}", &after[start..])),
                    None => "/",
                }
            }
            _ => target,
        };

        if !origin_form.starts_with('/') {
            return Err(PathError::NotAPath);
        }

        let (raw, query) = match origin_form.split_once('?') {
            Some((path, query)) => (path, Some(query.to_owned())),
            None => (origin_form, None),
        };

        let decoded = Self::decode(raw)?;
        let normalized = Self::remove_dot_segments(&decoded)?;
        Ok(Self { raw: raw.to_owned(), query, normalized })
    }

    /// `raw` percent-decoded, refusing invalid escapes, NUL and non-UTF-8.
    ///
    /// # Errors
    ///
    /// As [`RequestPath::parse`].
    pub fn decode(raw: &str) -> Result<String, PathError> {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;

        while index < bytes.len() {
            let octet = match bytes[index] {
                b'%' => {
                    let high = bytes.get(index + 1).and_then(|digit| (*digit as char).to_digit(16));
                    let low = bytes.get(index + 2).and_then(|digit| (*digit as char).to_digit(16));
                    let (Some(high), Some(low)) = (high, low) else {
                        return Err(PathError::BadEscape);
                    };
                    index += 3;
                    (high * 16 + low) as u8
                }
                octet => {
                    index += 1;
                    octet
                }
            };
            if octet == 0 {
                return Err(PathError::Nul);
            }
            out.push(octet);
        }

        String::from_utf8(out).map_err(|_| PathError::NotUTF8)
    }

    /// `path` with `.` and `..` segments resolved, as RFC 3986 §5.2.4 does,
    /// except that a `..` above the root is refused rather than dropped
    /// (such a path is not one a well-behaved client sends), and that runs
    /// of `/` are merged into one.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::AboveRoot`] for a `..` past the root.
    pub fn remove_dot_segments(path: &str) -> Result<String, PathError> {
        let mut segments: Vec<&str> = Vec::new();
        let mut pieces = path.split('/').skip(1).peekable();
        let mut trailing = false;

        while let Some(segment) = pieces.next() {
            let last = pieces.peek().is_none();
            match segment {
                // An empty segment (`//`) is dropped: many origin servers
                // merge slashes, and a route for `/admin` must not be
                // missed by `//admin`. A trailing slash is kept.
                "" => trailing = last,
                "." => trailing = last,
                ".." => {
                    if segments.pop().is_none() {
                        return Err(PathError::AboveRoot);
                    }
                    trailing = last;
                }
                segment => {
                    segments.push(segment);
                    trailing = false;
                }
            }
        }

        let mut out = String::with_capacity(path.len());
        for segment in &segments {
            out.push('/');
            out.push_str(segment);
        }
        if trailing || out.is_empty() {
            out.push('/');
        }
        Ok(out)
    }

    /// Whether the raw path, decoded, is already the normalized path, so
    /// that sending it on means the same to any server as the path routes
    /// were matched by.
    pub fn is_normal(&self) -> bool {
        Self::decode(&self.raw).is_ok_and(|decoded| decoded == self.normalized)
    }

    /// The target as received: the raw path and the query.
    pub fn target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.raw),
            None => self.raw.clone(),
        }
    }

    /// `path` percent-encoded for a request target: every octet outside
    /// RFC 3986's `pchar` and `/` is escaped.
    pub fn encode(path: &str) -> String {
        let keep = |octet: u8| octet.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&octet);
        soyokaze::codecs::percent::Percent::encode(path.as_bytes(), keep)
    }
}
