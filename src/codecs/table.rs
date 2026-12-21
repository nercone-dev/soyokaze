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

use crate::codecs::fields::{Entry, HeaderField, Mark, MarkMap};

/// Fields held newest first, within a capacity in octets.
///
/// Entries are counted by offset from the newest, so an offset means
/// something different once anything is inserted.
///
/// A table made with [`Table::indexed`] also keeps a [`TableIndex`], so
/// [`Table::find`] costs about the same however many entries the table
/// holds; one made with [`Table::new`] is searched from end to end. Only an
/// encoder searches its table, so only an encoder's needs the index.
#[derive(Debug, Clone, Default)]
pub struct Table {
    entries: VecDeque<Entry>,
    size: usize,
    capacity: usize,
    /// How many entries have ever been inserted, which numbers each entry
    /// for the index: the newest is `inserted - 1`.
    inserted: u64,
    index: Option<TableIndex>,
}

/// Where the entries of a [`Table`] are, by name and by name and value.
///
/// Each entry is recorded by its insertion number under its name's [`Mark`]
/// and under its field's ([`Mark::of_field`]), oldest first. Entries leave a
/// table oldest first too, so the entry evicted is always the front of every
/// list it is on, and keeping the index costs a constant amount per insertion
/// and per eviction.
///
/// Marks are hashes, so two names (or fields) can share a list; a lookup
/// confirms every candidate against the entry itself.
#[derive(Debug, Clone, Default)]
pub struct TableIndex {
    by_name: MarkMap<VecDeque<u64>>,
    by_field: MarkMap<VecDeque<u64>>,
}

impl TableIndex {
    /// Records the entry numbered `number`.
    pub fn insert(&mut self, entry: &Entry, number: u64) {
        self.by_name.entry(entry.mark).or_default().push_back(number);
        self.by_field.entry(Mark::of_field(entry.mark, entry.field.value.as_bytes())).or_default().push_back(number);
    }

    /// Forgets the entry numbered `number`, which must be the oldest the
    /// index holds.
    pub fn evict(&mut self, entry: &Entry, number: u64) {
        Self::forget(&mut self.by_name, entry.mark, number);
        Self::forget(&mut self.by_field, Mark::of_field(entry.mark, entry.field.value.as_bytes()), number);
    }

    /// Takes `number` off the front of the list under `mark`, dropping the
    /// list once it is empty so that names no longer in the table cost
    /// nothing.
    fn forget(map: &mut MarkMap<VecDeque<u64>>, mark: Mark, number: u64) {
        let Some(list) = map.get_mut(&mark) else {
            return;
        };

        if list.front() == Some(&number) {
            list.pop_front();
        }

        if list.is_empty() {
            map.remove(&mark);
        }
    }

    /// The insertion numbers recorded under a name's mark, oldest first.
    pub fn named(&self, mark: Mark) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.by_name.get(&mark).into_iter().flatten().copied()
    }

    /// The insertion numbers recorded under a field's mark, oldest first.
    pub fn valued(&self, mark: Mark) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.by_field.get(&mark).into_iter().flatten().copied()
    }

    /// Forgets every entry.
    pub fn clear(&mut self) {
        self.by_name.clear();
        self.by_field.clear();
    }
}

impl Table {
    /// An empty table holding at most `capacity` octets, searched from end
    /// to end; see [`Table::indexed`].
    pub fn new(capacity: usize) -> Self {
        Self { entries: VecDeque::new(), size: 0, capacity, inserted: 0, index: None }
    }

    /// An empty table holding at most `capacity` octets, with a
    /// [`TableIndex`] kept beside it for [`Table::find`].
    ///
    /// A table of `capacity` octets holds up to `capacity / 32` entries
    /// (RFC 7541 §4.1, RFC 9204 §3.2.1), so an encoder allowed a large table
    /// would otherwise compare every field it encodes with thousands of them.
    pub fn indexed(capacity: usize) -> Self {
        Self { index: Some(TableIndex::default()), ..Self::new(capacity) }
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

        let entry = Entry::of(field);
        if let Some(index) = &mut self.index {
            index.insert(&entry, self.inserted);
        }

        self.entries.push_front(entry);
        self.inserted += 1;
        true
    }

    /// Evicts the oldest entries until the table holds at most `limit`
    /// octets.
    pub fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let oldest = self.inserted - self.entries.len() as u64;
            let Some(evicted) = self.entries.pop_back() else {
                break;
            };

            self.size -= evicted.size();
            if let Some(index) = &mut self.index {
                index.evict(&evicted, oldest);
            }
        }

        if self.entries.is_empty()
            && let Some(index) = &mut self.index
        {
            index.clear();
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

        if let Some(index) = &self.index {
            return self.find_indexed(index, mark, field);
        }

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

    /// [`Table::find`] through the index: the newest exact match among the
    /// entries recorded under the field's mark, and failing one, the newest
    /// under its name's.
    fn find_indexed(&self, index: &TableIndex, mark: Mark, field: &HeaderField) -> Option<(usize, bool)> {
        let offset = |number: u64| (self.inserted - 1 - number) as usize;

        let exact = index.valued(Mark::of_field(mark, field.value.as_bytes())).rev().map(offset).find(|offset| {
            self.entries.get(*offset).is_some_and(|entry| entry.named(mark, field) && entry.valued(field))
        });

        if let Some(offset) = exact {
            return Some((offset, true));
        }

        index.named(mark).rev().map(offset).find(|offset| self.entries.get(*offset).is_some_and(|entry| entry.named(mark, field))).map(|offset| (offset, false))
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
