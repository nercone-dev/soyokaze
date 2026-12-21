//! [`Octets`], the byte string field values are held in.
//!
//! A field value is a sequence of octets (RFC 9110 §5.5): usually ASCII, but
//! `obs-text` (0x80 to 0xFF) is allowed and a recipient SHOULD treat it as
//! opaque data. [`Octets`] holds exactly the octets it was given, so two values
//! that differ on the wire stay different here — which is what a proxy, a
//! signature or a cache key built over a field relies on.
//!
//! Like [`Text`], it keeps anything up to [`INLINE`] octets in the value and
//! only reaches for the heap beyond that, since a field section is mostly
//! short values and allocating each one costs more than the message itself.
//! [`Text`] is built on it: a [`Text`] is an [`Octets`] known to be UTF-8.
//!
//! [`Text`]: crate::helpers::text::Text

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::Arc;

use crate::helpers::scan::Scan;

/// The longest run of octets held without allocating.
///
/// Chosen so that [`Octets`] fits in the same space as an `Arc<[u8]>` plus
/// its discriminant and length, which covers all but the longest field values.
pub const INLINE: usize = 30;

/// Where an [`Octets`] keeps its octets.
#[derive(Clone)]
enum Repr {
    /// Held in the value itself: the first `len` octets of `octets` are the
    /// string, and every octet after them is zero.
    ///
    /// The trailing zeros let two inline values be compared as whole arrays.
    Inline { len: u8, octets: [u8; INLINE] },
    /// Held on the heap, for anything longer than [`INLINE`].
    ///
    /// Shared rather than owned, so cloning a long field value — which the
    /// HPACK and QPACK tables do on every insertion and resolution — costs a
    /// reference count rather than a copy.
    Heap(Arc<[u8]>),
}

/// A short immutable byte string that stays off the heap.
///
/// It holds any octets at all and never converts them: [`Octets::as_bytes`]
/// gives back exactly what went in. [`Octets::to_str`] is the view for code
/// that wants text, and answers `None` rather than altering octets that are
/// not UTF-8. It derefs to `[u8]`.
#[derive(Clone)]
pub struct Octets(Repr);

impl Octets {
    /// No octets.
    pub const fn new() -> Self {
        Self(Repr::Inline { len: 0, octets: [0; INLINE] })
    }

    /// Copies octets, staying inline when they are short enough.
    #[inline]
    pub fn from_slice(octets: &[u8]) -> Self {
        if octets.len() > INLINE {
            return Self(Repr::Heap(octets.into()));
        }

        let mut inline = [0u8; INLINE];
        inline[..octets.len()].copy_from_slice(octets);
        Self(Repr::Inline { len: octets.len() as u8, octets: inline })
    }

    /// Takes ownership of a `Vec<u8>`.
    #[inline]
    pub fn from_vec(octets: Vec<u8>) -> Self {
        match octets.len() <= INLINE {
            true => Self::from_slice(&octets),
            false => Self(Repr::Heap(octets.into())),
        }
    }

    /// The octets held, wherever they live.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, octets } => &octets[..usize::from(*len)],
            Repr::Heap(octets) => octets,
        }
    }

    /// The octets as a string, or `None` when they are not UTF-8.
    ///
    /// Nothing is replaced: octets that are not UTF-8 have no string view,
    /// and [`Octets::as_bytes`] is how to read them.
    #[inline]
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(self.as_bytes()).ok()
    }

    /// The length in octets.
    #[inline]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether there are no octets.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the octets are held in the value rather than on the heap.
    pub fn is_inline(&self) -> bool {
        matches!(self.0, Repr::Inline { .. })
    }

    /// Lowercases the ASCII letters in place, leaving every other octet alone.
    ///
    /// A shared heap string is rebuilt rather than mutated, since other clones
    /// of it must not change under their holders.
    pub fn make_ascii_lowercase(&mut self) {
        match &mut self.0 {
            Repr::Inline { len, octets } => octets[..usize::from(*len)].make_ascii_lowercase(),
            Repr::Heap(octets) => match Arc::get_mut(octets) {
                Some(octets) => octets.make_ascii_lowercase(),
                None => *octets = octets.to_ascii_lowercase().into(),
            },
        }
    }

    /// Consumes the value and returns its octets.
    pub fn into_vec(self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl Default for Octets {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for Octets {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for Octets {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Borrow<[u8]> for Octets {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<&[u8]> for Octets {
    #[inline]
    fn from(octets: &[u8]) -> Self {
        Self::from_slice(octets)
    }
}

impl<const N: usize> From<&[u8; N]> for Octets {
    #[inline]
    fn from(octets: &[u8; N]) -> Self {
        Self::from_slice(octets)
    }
}

impl From<Vec<u8>> for Octets {
    #[inline]
    fn from(octets: Vec<u8>) -> Self {
        Self::from_vec(octets)
    }
}

impl From<&Vec<u8>> for Octets {
    fn from(octets: &Vec<u8>) -> Self {
        Self::from_slice(octets)
    }
}

impl From<&str> for Octets {
    #[inline]
    fn from(text: &str) -> Self {
        Self::from_slice(text.as_bytes())
    }
}

impl From<String> for Octets {
    #[inline]
    fn from(text: String) -> Self {
        Self::from_vec(text.into_bytes())
    }
}

impl From<&String> for Octets {
    fn from(text: &String) -> Self {
        Self::from_slice(text.as_bytes())
    }
}

impl From<std::borrow::Cow<'_, str>> for Octets {
    fn from(text: std::borrow::Cow<'_, str>) -> Self {
        match text {
            std::borrow::Cow::Borrowed(text) => Self::from(text),
            std::borrow::Cow::Owned(text) => Self::from(text),
        }
    }
}

impl From<bytes::Bytes> for Octets {
    fn from(octets: bytes::Bytes) -> Self {
        Self::from_slice(&octets)
    }
}

impl From<Octets> for Vec<u8> {
    fn from(octets: Octets) -> Self {
        octets.into_vec()
    }
}

impl PartialEq for Octets {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            // Everything past the length is zero, so two inline values are
            // equal exactly when their whole arrays are, which compiles to a
            // few fixed-width comparisons.
            (Repr::Inline { len, octets }, Repr::Inline { len: other_len, octets: other_octets }) => len == other_len && octets == other_octets,
            _ => self.as_bytes() == other.as_bytes(),
        }
    }
}

impl Eq for Octets {}

impl PartialEq<[u8]> for Octets {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        Scan::same(self.as_bytes(), other)
    }
}

impl PartialEq<&[u8]> for Octets {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        Scan::same(self.as_bytes(), other)
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Octets {
    #[inline]
    fn eq(&self, other: &&[u8; N]) -> bool {
        Scan::same(self.as_bytes(), other.as_slice())
    }
}

impl PartialEq<str> for Octets {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<&str> for Octets {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<String> for Octets {
    fn eq(&self, other: &String) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<Octets> for [u8] {
    fn eq(&self, other: &Octets) -> bool {
        Scan::same(self, other.as_bytes())
    }
}

impl PartialEq<Octets> for &[u8] {
    fn eq(&self, other: &Octets) -> bool {
        Scan::same(self, other.as_bytes())
    }
}

impl PartialEq<Octets> for str {
    fn eq(&self, other: &Octets) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<Octets> for &str {
    fn eq(&self, other: &Octets) -> bool {
        Scan::same(self.as_bytes(), other.as_bytes())
    }
}

impl PartialOrd for Octets {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Octets {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Hash for Octets {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // As `[u8]` hashes, since `Octets` borrows as one.
        self.as_bytes().hash(state);
    }
}

impl fmt::Debug for Octets {
    /// UTF-8 octets as a quoted string; anything else as a byte string with
    /// every octet outside printable ASCII escaped, so two values that differ
    /// are never shown the same.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_str() {
            Some(text) => fmt::Debug::fmt(text, f),
            None => write!(f, "b\"{}\"", self.as_bytes().escape_ascii()),
        }
    }
}
