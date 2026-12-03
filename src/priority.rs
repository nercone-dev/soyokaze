//! Extensible Prioritization Scheme for HTTP (RFC 9218).
//!
//! [`Priority`] is the pair of parameters RFC 9218 defines: an urgency from
//! 0 (most urgent) to 7, and whether the response may be delivered
//! incrementally. It is carried in the `Priority` header field and in the
//! `PRIORITY_UPDATE` frames of HTTP/2 and HTTP/3, both as a Structured
//! Fields Dictionary (RFC 9651), which [`Priority::parse`] reads and
//! [`Priority::to_field`] writes.
//!
//! The scheme is a hint: a parameter that is missing, of the wrong type or
//! out of range is ignored (RFC 9218 §4), and so is a value that does not
//! parse at all, which leaves the defaults in place.

use std::fmt;

use crate::codecs::structured::{BareItem, Dictionary, Item, Member};
use crate::types::Headers;

/// The priority of one response (RFC 9218 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Priority {
    /// The urgency, `u`: 0 is the most urgent, 7 the least (RFC 9218 §4.1).
    pub urgency: u8,
    /// The incremental flag, `i`: whether the client can use the response
    /// as it arrives, so it may share bandwidth with others (RFC 9218 §4.2).
    pub incremental: bool,
}

impl Priority {
    /// What a request without any signal gets: `u=3`, not incremental
    /// (RFC 9218 §4.1, §4.2).
    pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
    /// The least urgent urgency (RFC 9218 §4.1).
    pub const LOWEST: u8 = 7;
    /// The name of the header field (RFC 9218 §5).
    pub const FIELD: &'static str = "priority";

    /// A priority, with `urgency` clamped to 0..=7.
    pub fn new(urgency: u8, incremental: bool) -> Self {
        Self { urgency: urgency.min(Self::LOWEST), incremental }
    }

    /// Reads a `Priority` field value or a `PRIORITY_UPDATE` priority field
    /// value: the defaults, overridden by whichever parameters `value`
    /// carries. A value that does not parse yields the defaults.
    pub fn parse(value: &[u8]) -> Self {
        Self::DEFAULT.merged(value)
    }

    /// Reads the `Priority` fields of `headers`, joined as one list
    /// (RFC 9110 §5.3).
    pub fn of(headers: &Headers) -> Self {
        Self::DEFAULT.merged_from(headers).unwrap_or(Self::DEFAULT)
    }

    /// `self`, with whichever parameters `value` carries put in place
    /// (RFC 9218 §4, §8). A value that does not parse changes nothing.
    pub fn merged(self, value: &[u8]) -> Self {
        let Ok(dictionary) = Dictionary::parse(value) else {
            return self;
        };

        let mut merged = self;
        if let Some(Member::Item(Item { bare: BareItem::Integer(urgency @ 0..=7), .. })) = dictionary.get("u") {
            merged.urgency = *urgency as u8;
        }
        if let Some(Member::Item(Item { bare: BareItem::Boolean(incremental), .. })) = dictionary.get("i") {
            merged.incremental = *incremental;
        }
        merged
    }

    /// `self`, with the parameters of the `Priority` fields of `headers` put
    /// in place, or `None` when `headers` carries no `Priority` field. This is
    /// how a server combines a client's signal with its own response field
    /// (RFC 9218 §8): a parameter the response leaves out keeps the client's
    /// value.
    pub fn merged_from(self, headers: &Headers) -> Option<Self> {
        let mut lines = headers.get_all_bytes(Self::FIELD).peekable();
        lines.peek()?;

        let mut joined = Vec::new();
        for line in lines {
            if !joined.is_empty() {
                joined.extend_from_slice(b", ");
            }
            joined.extend_from_slice(line);
        }
        Some(self.merged(&joined))
    }

    /// The field value: the parameters that differ from the defaults, or an
    /// empty string when none do (RFC 9218 §4: a parameter at its default
    /// can be left out).
    pub fn to_field(self) -> String {
        let mut dictionary = Dictionary::default();
        if self.urgency != Self::DEFAULT.urgency {
            dictionary.set("u", Member::Item(Item::new(BareItem::Integer(i64::from(self.urgency)))));
        }
        if self.incremental != Self::DEFAULT.incremental {
            dictionary.set("i", Member::Item(Item::new(BareItem::Boolean(self.incremental))));
        }
        dictionary.to_string()
    }
}

impl Default for Priority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_field())
    }
}
