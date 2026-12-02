//! The dynamic table storage HPACK and QPACK share.
//!
//! Both formats keep the fields that have gone past in a table bounded by a
//! capacity in octets, charge each entry its [`HeaderField::size`] against it
//! (RFC 7541 §4.1, RFC 9204 §3.2.1), and evict the oldest entry first to make
//! room (RFC 7541 §4.4, RFC 9204 §3.2.2). [`Table`] is that much and no more:
//! how an entry is numbered, and what an entry too large for the table means,
//! differ between the two and are left to [`hpack::DynamicTable`] and
//! [`qpack::DynamicTable`].
//!
//! [`hpack::DynamicTable`]: crate::codecs::hpack::DynamicTable
//! [`qpack::DynamicTable`]: crate::codecs::qpack::DynamicTable

use std::collections::VecDeque;

use crate::codecs::fields::{Entry, HeaderField, Mark};

/// Fields held newest first, within a capacity in octets.
///
/// Entries are counted by offset from the newest, so an offset means
/// something different once anything is inserted.
#[derive(Debug, Clone, Default)]
pub struct Table {
    entries: VecDeque<Entry>,
    size: usize,
    capacity: usize,
}

impl Table {
    /// An empty table holding at most `capacity` octets.
    pub fn new(capacity: usize) -> Self {
        Self { entries: VecDeque::new(), size: 0, capacity }
    }

    /// Whether a field could ever fit in the table as it is sized now.
    pub fn fits(&self, field: &HeaderField) -> bool {
        field.size() <= self.capacity
    }

    /// Inserts a field as the newest entry, evicting the oldest ones to make
    /// room.
    ///
    /// `false`, with the table left exactly as it was, when the field could
    /// not fit even in an empty table; see [`Table::fits`].
    pub fn insert(&mut self, field: HeaderField) -> bool {
        let Some(room) = self.capacity.checked_sub(field.size()) else {
            return false;
        };

        self.evict_to(room);
        self.size += field.size();
        self.entries.push_front(Entry::of(field));
        true
    }

    /// Evicts the oldest entries until the table holds at most `limit`
    /// octets.
    pub fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.entries.pop_back() {
                Some(evicted) => self.size -= evicted.size(),
                None => break,
            }
        }
    }

    /// Changes the capacity, evicting until the table is under it.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }

    /// The field `offset` places back from the newest entry.
    pub fn get(&self, offset: usize) -> Option<&HeaderField> {
        self.entries.get(offset).map(|entry| &entry.field)
    }

    /// The entries, newest first.
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, Entry> {
        self.entries.iter()
    }

    /// Finds the best offset for a field.
    ///
    /// The flag says whether the value matched too: the newest entry matching
    /// name and value is preferred, and failing one, the newest matching the
    /// name.
    pub fn find(&self, field: &HeaderField) -> Option<(usize, bool)> {
        let mark = Mark::of(&field.name);
        let mut name_only = None;

        for (offset, entry) in self.entries.iter().enumerate() {
            if !entry.named(mark, field) {
                continue;
            }

            if entry.valued(field) {
                return Some((offset, true));
            }

            name_only.get_or_insert(offset);
        }

        name_only.map(|offset| (offset, false))
    }

    /// How many octets the entries account for, [`HeaderField::OVERHEAD`]
    /// included.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The current capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many entries the table holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
