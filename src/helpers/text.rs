//! [`Text`], the string type field names, targets and other text are held in.
//!
//! A field section is mostly short strings — `host`, `accept`, `gzip`, a
//! status code — and allocating each one costs more than the message itself.
//! [`Text`] keeps anything up to [`INLINE`] octets in the value and only
//! reaches for the heap beyond that.
//!
//! [`Text`] is an [`Octets`] known to be UTF-8, so it shares that type's
//! storage; field values, which may carry octets that are not UTF-8, are held
//! in [`Octets`] itself.
//!
//! [`Text`] is immutable apart from [`Text::make_ascii_lowercase`], which is
//! what field names need, and compares and hashes as the string it holds, so
//! it can stand in for `&str` in a map.

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use crate::helpers::octets::Octets;
use crate::helpers::scan::Scan;

/// The longest string held without allocating: [`octets::INLINE`], since a
/// [`Text`] keeps its octets in an [`Octets`].
///
/// [`octets::INLINE`]: crate::helpers::octets::INLINE
pub const INLINE: usize = crate::helpers::octets::INLINE;

/// A short immutable string that stays off the heap.
///
/// An [`Octets`] known to be UTF-8: every constructor takes a `&str`, decodes
/// octets as UTF-8, or checks them ([`Text::from_octets`]), so a [`Text`] is
/// always valid UTF-8. It derefs to `str`, so the usual string methods are
/// available on it directly.
#[derive(Clone)]
pub struct Text(Octets);

impl Text {
    /// The empty string.
    pub const fn new() -> Self {
        Self(Octets::new())
    }

    /// Copies a string slice, staying inline when it is short enough.
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn from_str(text: &str) -> Self {
        Self(Octets::from_slice(text.as_bytes()))
    }

    /// Takes ownership of a `String`.
    #[inline]
    pub fn from_string(text: String) -> Self {
        Self(Octets::from_vec(text.into_bytes()))
    }

    /// Takes octets as they are when they are UTF-8, and hands them back
    /// untouched when they are not.
    ///
    /// Nothing is copied either way: a long value keeps sharing its heap
    /// octets.
    ///
    /// # Errors
    ///
    /// Returns the octets themselves when they are not UTF-8.
    #[inline]
    pub fn from_octets(octets: Octets) -> Result<Self, Octets> {
        match std::str::from_utf8(octets.as_bytes()) {
            Ok(_) => Ok(Self(octets)),
            Err(_) => Err(octets),
        }
    }

    /// Copies octets when they are UTF-8, or `None` when they are not.
    #[inline]
    pub fn from_utf8(octets: &[u8]) -> Option<Self> {
        std::str::from_utf8(octets).ok().map(Self::from_str)
    }

    /// Copies octets, replacing anything that is not UTF-8.
    ///
    /// Each maximal invalid sequence becomes one U+FFFD, exactly as
    /// [`String::from_utf8_lossy`] does. This changes the octets, and so is
    /// never what a field value goes through; field values are [`Octets`].
    #[inline]
    pub fn from_utf8_lossy(octets: &[u8]) -> Self {
        match std::str::from_utf8(octets) {
            Ok(text) => Self::from_str(text),
            Err(_) => Self::from_string(String::from_utf8_lossy(octets).into_owned()),
        }
    }

    /// [`Text::from_utf8_lossy`], with the ASCII letters lowercased.
    ///
    /// Meant for field names a parser has already held to `token` (RFC 9110
    /// §5.6.2), which are ASCII and so come through unchanged but for case.
    #[inline]
    pub fn from_ascii_lowercase(octets: &[u8]) -> Self {
        let mut text = Self::from_utf8_lossy(octets);
        text.make_ascii_lowercase();
        text
    }

    /// The string held, wherever it lives.
    #[inline]
    pub fn as_str(&self) -> &str {
        let octets = self.0.as_bytes();
        debug_assert!(std::str::from_utf8(octets).is_ok(), "a Text holds UTF-8");
        // SAFETY: the octets are UTF-8. The field is private to this module,
        // and every constructor here takes a `&str` or a `String`
        // (`from_str`, `from_string`, `new`), checks the octets
        // (`from_octets`, `from_utf8`), or produces UTF-8
        // (`from_utf8_lossy`); the one change made afterwards,
        // `make_ascii_lowercase`, rewrites ASCII octets as other ASCII octets
        // and touches nothing else, which keeps them UTF-8. Checking them
        // again on every call is what this replaces: every field name is
        // read through here, often several times per field, and the check
        // was a measurable share of a request's cost.
        unsafe { std::str::from_utf8_unchecked(octets) }
    }

    /// The octets of the string held.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The octets, as the byte string the text is held in.
    #[inline]
    pub fn as_octets(&self) -> &Octets {
        &self.0
    }

    /// The length in octets, not characters.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the string is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the octets are held in the value rather than on the heap.
    pub fn is_inline(&self) -> bool {
        self.0.is_inline()
    }

    /// Lowercases the ASCII letters in place, leaving everything else alone.
    ///
    /// A shared heap string is rebuilt rather than mutated, since other clones
    /// of it must not change under their holders.
    pub fn make_ascii_lowercase(&mut self) {
        self.0.make_ascii_lowercase();
    }

    /// Consumes the text and returns a `String`.
    pub fn into_string(self) -> String {
        self.as_str().to_owned()
    }

    /// Consumes the text and returns its octets.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_vec()
    }

    /// Consumes the text and returns the byte string it is held in, without
    /// copying.
    pub fn into_octets(self) -> Octets {
        self.0
    }
}

impl Default for Text {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for Text {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for Text {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for Text {
    #[inline]
    fn from(text: &str) -> Self {
        Self::from_str(text)
    }
}

impl From<String> for Text {
    #[inline]
    fn from(text: String) -> Self {
        Self::from_string(text)
    }
}

impl From<&String> for Text {
    fn from(text: &String) -> Self {
        Self::from_str(text)
    }
}

impl From<std::borrow::Cow<'_, str>> for Text {
    fn from(text: std::borrow::Cow<'_, str>) -> Self {
        match text {
            std::borrow::Cow::Borrowed(text) => Self::from_str(text),
            std::borrow::Cow::Owned(text) => Self::from_string(text),
        }
    }
}

impl From<Text> for Octets {
    #[inline]
    fn from(text: Text) -> Self {
        text.into_octets()
    }
}

impl From<&Text> for Octets {
    #[inline]
    fn from(text: &Text) -> Self {
        text.0.clone()
    }
}

impl From<Text> for String {
    fn from(text: Text) -> Self {
        text.into_string()
    }
}

impl PartialEq for Text {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for Text {}

impl PartialEq<str> for Text {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<&str> for Text {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<String> for Text {
    fn eq(&self, other: &String) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<Text> for str {
    fn eq(&self, other: &Text) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<Text> for &str {
    fn eq(&self, other: &Text) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialOrd for Text {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Text {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for Text {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
