//! HPACK, the field compression format HTTP/2 uses.
//!
//! A field is sent either as an index into a table both ends agree on, or as a
//! literal that may then be added to that table. The static table is fixed and
//! shared; the dynamic table is built up over the connection from the fields
//! that have gone past, and each direction has its own pair — the sender's
//! [`Encoder`] and the receiver's [`Decoder`] — whose contents must stay in
//! step. That is why a field block that will not decode is fatal to the whole
//! connection rather than to one stream: once the tables diverge, nothing that
//! follows can be read.
//!
//! The vocabulary and wire primitives — [`HeaderField`], [`fields::Integer`],
//! [`fields::StringLiteral`], [`fields::StaticIndex`] — are shared with QPACK
//! and live in [`fields`].
//!
//! [`fields`]: crate::codecs::fields

use std::fmt;
use std::sync::OnceLock;

use crate::codecs::fields::{self, HeaderField, Integer, StaticIndex, StringLiteral};
use crate::codecs::huffman;
use crate::codecs::table::Table;

/// The static table, and the reverse index over it.
pub struct StaticTable;

impl StaticTable {
    /// The entries, indexed from 1.
    pub fn entries() -> &'static [HeaderField; 61] {
        static STATIC_TABLE: OnceLock<[HeaderField; 61]> = OnceLock::new();
        STATIC_TABLE.get_or_init(|| {
            [
                (":authority", ""),                  // 1
                (":method", "GET"),                  // 2
                (":method", "POST"),                 // 3
                (":path", "/"),                      // 4
                (":path", "/index.html"),            // 5
                (":scheme", "http"),                 // 6
                (":scheme", "https"),                // 7
                (":status", "200"),                  // 8
                (":status", "204"),                  // 9
                (":status", "206"),                  // 10
                (":status", "304"),                  // 11
                (":status", "400"),                  // 12
                (":status", "404"),                  // 13
                (":status", "500"),                  // 14
                ("accept-charset", ""),              // 15
                ("accept-encoding", "gzip, deflate"), // 16
                ("accept-language", ""),             // 17
                ("accept-ranges", ""),               // 18
                ("accept", ""),                      // 19
                ("access-control-allow-origin", ""), // 20
                ("age", ""),                         // 21
                ("allow", ""),                       // 22
                ("authorization", ""),               // 23
                ("cache-control", ""),               // 24
                ("content-disposition", ""),         // 25
                ("content-encoding", ""),            // 26
                ("content-language", ""),            // 27
                ("content-length", ""),              // 28
                ("content-location", ""),            // 29
                ("content-range", ""),               // 30
                ("content-type", ""),                // 31
                ("cookie", ""),                      // 32
                ("date", ""),                        // 33
                ("etag", ""),                        // 34
                ("expect", ""),                      // 35
                ("expires", ""),                     // 36
                ("from", ""),                        // 37
                ("host", ""),                        // 38
                ("if-match", ""),                    // 39
                ("if-modified-since", ""),           // 40
                ("if-none-match", ""),               // 41
                ("if-range", ""),                    // 42
                ("if-unmodified-since", ""),         // 43
                ("last-modified", ""),               // 44
                ("link", ""),                        // 45
                ("location", ""),                    // 46
                ("max-forwards", ""),                // 47
                ("proxy-authenticate", ""),          // 48
                ("proxy-authorization", ""),         // 49
                ("range", ""),                       // 50
                ("referer", ""),                     // 51
                ("refresh", ""),                     // 52
                ("retry-after", ""),                 // 53
                ("server", ""),                      // 54
                ("set-cookie", ""),                  // 55
                ("strict-transport-security", ""),   // 56
                ("transfer-encoding", ""),           // 57
                ("user-agent", ""),                  // 58
                ("vary", ""),                        // 59
                ("via", ""),                         // 60
                ("www-authenticate", ""),            // 61
            ]
            .map(|(name, value)| HeaderField::new(name, value))
        })
    }

    /// The reverse index over the HPACK static table, built on first use.
    pub fn index() -> &'static StaticIndex {
        static INDEX: OnceLock<StaticIndex> = OnceLock::new();
        INDEX.get_or_init(|| StaticIndex::new(StaticTable::entries(), 1))
    }

    /// Finds a field in the static table.
    ///
    /// The flag says whether the value matched too; `false` means the index
    /// names the field name only.
    pub fn find(field: &HeaderField) -> Option<(usize, bool)> {
        let (named, exact) = StaticTable::index().lookup(&field.name, &field.value);

        match (exact, named) {
            (Some(index), _) => Some((index, true)),
            (None, Some(index)) => Some((index, false)),
            (None, None) => None,
        }
    }
}

/// The table of fields built up over one direction of a connection.
///
/// Entries are indexed from the most recent, so an index means something
/// different once anything is inserted. Insertion evicts from the far end
/// until the new entry fits.
pub struct DynamicTable {
    table: Table,
}

impl DynamicTable {
    /// The capacity both ends assume before any setting says otherwise.
    pub const DEFAULT_CAPACITY: usize = 4096;

    /// An empty table holding at most `capacity` octets.
    pub fn new(capacity: usize) -> Self {
        Self { table: Table::new(capacity) }
    }

    /// An empty table holding at most `capacity` octets, indexed so that
    /// [`DynamicTable::find`] does not walk every entry; see
    /// [`Table::indexed`]. What an [`Encoder`] keeps.
    pub fn indexed(capacity: usize) -> Self {
        Self { table: Table::indexed(capacity) }
    }

    /// Inserts a field at the front, evicting from the back to make room.
    ///
    /// A field larger than the whole table empties it and is then dropped,
    /// which RFC 7541 §4.4 requires rather than an error.
    pub fn insert(&mut self, field: HeaderField) {
        if !self.table.insert(field) {
            self.table.evict_to(0);
        }
    }

    /// Whether a field could ever fit in the table as it is sized now.
    pub fn fits(&self, field: &HeaderField) -> bool {
        self.table.fits(field)
    }

    /// The entry `index` places back from the most recent insertion.
    pub fn get(&self, index: usize) -> Option<&HeaderField> {
        self.table.get(index)
    }

    /// Changes the capacity, evicting until the table is under it.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.table.set_capacity(capacity);
    }

    /// How many octets the entries account for, [`HeaderField::OVERHEAD`] included.
    pub fn size(&self) -> usize {
        self.table.size()
    }

    /// The current capacity.
    pub fn capacity(&self) -> usize {
        self.table.capacity()
    }

    /// How many entries the table holds.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the table holds no entries.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Finds the best offset for a field in the dynamic table.
    ///
    /// The flag says whether the value matched too. Offsets count from the
    /// most recent insertion, which is how the wire indexes the table once
    /// the static entries are stepped over.
    pub fn find(&self, field: &HeaderField) -> Option<(usize, bool)> {
        self.table.find(field)
    }
}

/// Why a field block would not decode.
///
/// Every one of these but [`Error::DecodedSizeExceeded`] is fatal to the
/// connection: the tables have diverged, so nothing that follows can be read
/// either.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// An index addresses no entry in either table.
    IndexOutOfRange(u64),
    /// An integer would not fit in 64 bits.
    IntegerOverflow,
    /// A capacity update asks for more than the negotiated ceiling.
    InvalidCapacityUpdate,
    /// A capacity update follows a field rather than opening the block.
    ///
    /// RFC 7541 §4.2 admits one only at the beginning of a block.
    MisplacedCapacityUpdate,
    /// A block opens with a field while the table is still larger than the
    /// ceiling this end now allows.
    ///
    /// RFC 7541 §4.2: once the maximum has gone down, the first block after
    /// has to open with a capacity update bringing the table under it.
    MissingCapacityUpdate,
    /// A representation runs past the end of the block.
    Incomplete,
    /// A Huffman string would not decode.
    Huffman(huffman::DecodeError),
    /// A field name is not UTF-8, so it cannot be a token (RFC 9110 §5.1).
    ///
    /// Refused here rather than altered, since altering it would change the
    /// size the dynamic table charges for it and leave the two ends' tables
    /// apart. A message carrying it would be malformed anyway (RFC 9113
    /// §8.2.1, RFC 9114 §4.2), and RFC 9113 §5.4.1 and RFC 9114 §8 let an
    /// endpoint treat that as fatal to the connection.
    InvalidName,
    /// The decoded fields exceed what the decoder was told to accept.
    ///
    /// The one error that leaves the table in step: the block was decoded to
    /// its end all the same (see [`Decoder::decode`]), so only the block's
    /// own message is lost.
    DecodedSizeExceeded,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange(index) => write!(f, "index {index} is out of range"),
            Self::IntegerOverflow => write!(f, "integer representation overflowed"),
            Self::InvalidCapacityUpdate => write!(f, "dynamic table capacity update exceeds the negotiated limit"),
            Self::MisplacedCapacityUpdate => write!(f, "dynamic table capacity update follows a field"),
            Self::MissingCapacityUpdate => write!(f, "block does not open with the dynamic table capacity update the reduced limit requires"),
            Self::Incomplete => write!(f, "representation ends before the block does"),
            Self::Huffman(err) => write!(f, "huffman error: {err}"),
            Self::InvalidName => write!(f, "field name is not UTF-8"),
            Self::DecodedSizeExceeded => write!(f, "decoded header list exceeds the permitted size"),
        }
    }
}

impl std::error::Error for Error {}

impl From<huffman::DecodeError> for Error {
    fn from(err: huffman::DecodeError) -> Self {
        Self::Huffman(err)
    }
}

impl From<fields::Error> for Error {
    fn from(err: fields::Error) -> Self {
        match err {
            fields::Error::IntegerOverflow => Self::IntegerOverflow,
            fields::Error::Incomplete => Self::Incomplete,
            fields::Error::Huffman(err) => Self::Huffman(err),
            fields::Error::Name => Self::InvalidName,
        }
    }
}

/// The sending half of one direction of a connection.
///
/// Holds the dynamic table as the sender believes it to be. Every block it
/// produces must reach the peer's [`Decoder`] in order and be decoded, or the
/// two tables part ways.
pub struct Encoder {
    dynamic_table: DynamicTable,
    max_capacity: usize,
    capacity_limit: usize,
    pending_size_update: Option<usize>,
    pending_smallest: Option<usize>,
}

impl Encoder {
    /// The capacity this encoder is willing to keep, whatever the peer permits.
    pub const DEFAULT_CAPACITY_LIMIT: usize = 4096;

    /// An encoder with an empty table of [`DynamicTable::DEFAULT_CAPACITY`].
    pub fn new() -> Self {
        Self {
            dynamic_table: DynamicTable::indexed(DynamicTable::DEFAULT_CAPACITY),
            max_capacity: DynamicTable::DEFAULT_CAPACITY,
            capacity_limit: Self::DEFAULT_CAPACITY_LIMIT,
            pending_size_update: None,
            pending_smallest: None,
        }
    }

    /// Encodes one field block.
    pub fn encode(&mut self, headers: &[HeaderField]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 8 + 16);
        self.encode_into(&mut out, headers);
        out
    }

    /// [`Encoder::encode`], appending to a buffer the caller reuses.
    ///
    /// Any pending size update is emitted first, since the format requires it
    /// to lead the block. When the capacity went down and back up since the
    /// last block, the smallest it reached is announced before the one it
    /// settled on, as RFC 7541 §4.2 requires: the peer's decoder has to evict
    /// what the smaller table would have, or the two tables part ways.
    pub fn encode_into(&mut self, out: &mut Vec<u8>, headers: &[HeaderField]) {
        out.reserve(headers.len() * 8 + 16);

        if let Some(capacity) = self.pending_size_update.take() {
            if let Some(smallest) = self.pending_smallest.take().filter(|smallest| *smallest < capacity) {
                Integer::encode(out, smallest as u64, 5, 0x20);
            }

            Integer::encode(out, capacity as u64, 5, 0x20);
        }

        for field in headers {
            self.encode_field(out, field);
        }
    }

    /// Picks the reference to use for a field.
    ///
    /// Returns the best index across both tables and whether the value
    /// matched as well as the name; `false` means the index names the field
    /// name only, and the value has to be sent as a literal.
    pub fn reference(&self, field: &HeaderField) -> Option<(usize, bool)> {
        let in_static = StaticTable::find(field);
        if let Some((index, true)) = in_static {
            return Some((index, true));
        }

        let base = StaticTable::entries().len() + 1;
        let in_dynamic = self.dynamic_table.find(field).map(|(offset, exact)| (base + offset, exact));
        if let Some((index, true)) = in_dynamic {
            return Some((index, true));
        }

        in_static.or(in_dynamic)
    }

    /// Encodes one field, and inserts it into the table if it is
    /// [`HeaderField::indexable`].
    ///
    /// A field already in a table is sent as a bare index. Otherwise it goes
    /// out as a literal, against a name index where one exists.
    ///
    /// A field that is not indexable — [`HeaderField::never_indexed`], or
    /// sensitive — always goes out as a "Literal Header Field Never Indexed"
    /// (RFC 7541 §6.2.3), even when a table holds it whole: the
    /// representation is what tells every intermediary after this one to
    /// keep it out of its tables too (§7.1.3), and a bare index would not
    /// carry that. Its name may still be referenced by index.
    ///
    /// A field larger than the whole table goes out as a "Literal Header
    /// Field without Indexing" (§6.2.2): inserting it would only empty the
    /// table at both ends (§4.4), and every other field of every message
    /// after it would be sent in full again.
    pub fn encode_field(&mut self, out: &mut Vec<u8>, field: &HeaderField) {
        let indexable = field.indexable();
        let found = self.reference(field);

        if indexable && let Some((index, true)) = found {
            Integer::encode(out, index as u64, 7, 0x80);
            return;
        }

        // An index that matched name and value names the name as well, so
        // it serves as a name reference for a literal.
        let index = found.map_or(0, |(index, _)| index as u64);
        let inserted = indexable && self.dynamic_table.fits(field);

        if inserted {
            Integer::encode(out, index, 6, 0x40);
        } else if indexable {
            Integer::encode(out, index, 4, 0x00);
        } else {
            Integer::encode(out, index, 4, 0x10);
        }

        if index == 0 {
            StringLiteral::encode_shorter(out, field.name.as_bytes(), 7, 0x00);
        }
        StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);

        if inserted {
            self.dynamic_table.insert(field.clone());
        }
    }

    /// Sets the ceiling the peer advertised, and arranges for the next block
    /// to announce the capacity chosen under it.
    ///
    /// Called when the peer's `SETTINGS_HEADER_TABLE_SIZE` arrives. The
    /// capacity actually used is the smaller of what the peer permits and
    /// [`Encoder::capacity_limit`]. A ceiling that leaves that capacity where
    /// it was announces nothing, since the peer's table has not changed.
    pub fn set_max_capacity(&mut self, max_capacity: usize) {
        self.max_capacity = max_capacity;
        self.resize(max_capacity.min(self.capacity_limit));
    }

    /// Bounds the capacity this encoder keeps, whatever the peer permits.
    pub fn set_capacity_limit(&mut self, capacity_limit: usize) {
        self.capacity_limit = capacity_limit;
        if self.dynamic_table.capacity() > capacity_limit {
            self.resize(capacity_limit);
        }
    }

    /// Moves the table to `capacity` and arranges for the next block to say so.
    ///
    /// The smallest capacity passed through on the way is remembered as well,
    /// since that is what decides what the peer has to evict.
    pub fn resize(&mut self, capacity: usize) {
        if capacity == self.dynamic_table.capacity() {
            return;
        }

        self.dynamic_table.set_capacity(capacity);
        self.pending_size_update = Some(capacity);
        self.pending_smallest = Some(self.pending_smallest.map_or(capacity, |smallest| smallest.min(capacity)));
    }

    /// The capacity this encoder is willing to keep.
    pub fn capacity_limit(&self) -> usize {
        self.capacity_limit
    }

    /// The ceiling the peer advertised.
    pub fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// The table as the encoder believes the peer's decoder holds it.
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.dynamic_table
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// The receiving half of one direction of a connection.
///
/// Holds the dynamic table as the receiver has rebuilt it. Blocks have to be
/// fed in the order they arrived, since each one may change the table the next
/// one is read against.
pub struct Decoder {
    dynamic_table: DynamicTable,
    max_capacity: usize,
    max_decoded_size: usize,
    scratch: Vec<u8>,
    section: usize,
}

impl Decoder {
    /// The decoded field list size a decoder accepts until told otherwise.
    pub const DEFAULT_MAX_DECODED_SIZE: usize = 64 * 1024;

    /// A decoder with an empty table of [`DynamicTable::DEFAULT_CAPACITY`],
    /// accepting up to [`Decoder::DEFAULT_MAX_DECODED_SIZE`] of decoded fields.
    pub fn new() -> Self {
        Self {
            dynamic_table: DynamicTable::new(DynamicTable::DEFAULT_CAPACITY),
            max_capacity: DynamicTable::DEFAULT_CAPACITY,
            max_decoded_size: Self::DEFAULT_MAX_DECODED_SIZE,
            scratch: Vec::new(),
            section: HeaderField::SECTION_FLOOR,
        }
    }

    /// Decodes one field block, updating the table as it goes.
    ///
    /// A block that decodes to more than [`Decoder::set_max_decoded_size`]
    /// allows is still decoded to its end, keeping every insertion it makes,
    /// and only its fields are dropped: the table is then where the peer's
    /// encoder believes it is, so the block costs its stream and nothing
    /// more (RFC 9113 §10.5.1). The fields past the ceiling are not kept, so
    /// such a block costs no more memory than one within it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecodedSizeExceeded`] for a block too large, with the
    /// table in step with the peer's. Every other [`Error`] is fatal to the
    /// connection, because the table is left in a state the peer does not
    /// share.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<HeaderField>, Error> {
        let mut scratch = std::mem::take(&mut self.scratch);
        let decoded = self.decode_into(block, &mut scratch);
        self.scratch = scratch;
        decoded
    }

    /// [`Decoder::decode`], decoding through a buffer the caller reuses.
    ///
    /// # Errors
    ///
    /// As [`Decoder::decode`].
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut Vec<u8>) -> Result<Vec<HeaderField>, Error> {
        let mut headers = Vec::new();
        let mut decoded_size = 0usize;
        let mut exceeded = false;
        let mut rest = block;

        while let Some(first) = rest.first() {
            // Anything but a capacity update is a field, and none may be read
            // against a table larger than the ceiling now in force.
            if first & 0xe0 != 0x20 && self.dynamic_table.capacity() > self.max_capacity {
                return Err(Error::MissingCapacityUpdate);
            }

            let (consumed, field) = match first {
                _ if first & 0x80 != 0 => {
                    let (consumed, index) = Integer::decode(rest, 7)?;
                    let field = self.resolve(index)?;

                    // Past the ceiling, a reference changes nothing in the
                    // table, so it is only checked, not copied.
                    if exceeded {
                        rest = &rest[consumed..];
                        continue;
                    }

                    (consumed, Some(field.clone()))
                }

                _ if first & 0x40 != 0 => {
                    let (consumed, field) = self.decode_literal(rest, 6, scratch)?;
                    self.dynamic_table.insert(field.clone());
                    (consumed, Some(field))
                }

                _ if first & 0x20 != 0 => {
                    // Every field adds to the size, so a size of zero is
                    // a block with no field yet, whether or not the fields
                    // are being kept.
                    if decoded_size != 0 {
                        return Err(Error::MisplacedCapacityUpdate);
                    }

                    // A capacity past what the address space can hold is past
                    // the maximum too; truncating it would admit a smaller one.
                    let (consumed, capacity) = Integer::decode(rest, 5)?;
                    let capacity = usize::try_from(capacity)
                        .ok()
                        .filter(|capacity| *capacity <= self.max_capacity)
                        .ok_or(Error::InvalidCapacityUpdate)?;

                    self.dynamic_table.set_capacity(capacity);
                    (consumed, None)
                }

                // Without indexing (0000) or never indexed (0001); the second
                // is recorded on the field, so whoever forwards it encodes it
                // the same way (RFC 7541 §6.2.3).
                _ => {
                    let (consumed, field) = self.decode_literal(rest, 4, scratch)?;
                    (consumed, Some(field.with_never_indexed(first & 0x10 != 0)))
                }
            };

            if let Some(field) = field {
                decoded_size = decoded_size.saturating_add(field.size());
                if decoded_size > self.max_decoded_size {
                    // Read on to the end of the block, so that every
                    // insertion it makes is made here too.
                    exceeded = true;
                    headers = Vec::new();
                }

                if exceeded {
                    rest = &rest[consumed..];
                    continue;
                }

                if headers.is_empty() {
                    headers.reserve(HeaderField::section_hint(self.section));
                }

                headers.push(field);
            }

            rest = &rest[consumed..];
        }

        if exceeded {
            return Err(Error::DecodedSizeExceeded);
        }

        self.section = headers.len();
        Ok(headers)
    }

    /// Bounds the decoded size of one field block.
    ///
    /// This is what stops a small block of indexed references from expanding
    /// into an unbounded field list.
    pub fn set_max_decoded_size(&mut self, max_size: usize) {
        self.max_decoded_size = max_size;
    }

    /// Resolves a wire index across the static and dynamic tables.
    ///
    /// Indices from 1 address the static table, and continue past its end into
    /// the dynamic one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfRange`] for zero, which addresses nothing,
    /// and for anything past the end of the dynamic table.
    pub fn resolve(&self, index: u64) -> Result<&HeaderField, Error> {
        if index == 0 {
            return Err(Error::IndexOutOfRange(index));
        }

        let table = StaticTable::entries();

        if index <= table.len() as u64 {
            return Ok(&table[index as usize - 1]);
        }

        usize::try_from(index - table.len() as u64 - 1)
            .ok()
            .and_then(|offset| self.dynamic_table.get(offset))
            .ok_or(Error::IndexOutOfRange(index))
    }

    /// Decodes one literal representation, whose name may itself be an index.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfRange`] when a name index addresses nothing,
    /// [`Error::InvalidName`] when a literal name is not UTF-8, and otherwise
    /// as [`Integer::decode`] and [`StringLiteral::decode_into`]. The value is
    /// read as the octets that were sent ([`StringLiteral::decode_octets_into`]).
    pub fn decode_literal(&self, input: &[u8], prefix_bits: u8, scratch: &mut Vec<u8>) -> Result<(usize, HeaderField), Error> {
        let (mut consumed, index) = Integer::decode(input, prefix_bits)?;

        let name = if index == 0 {
            let (taken, name) = StringLiteral::decode_text_into(&input[consumed..], 7, scratch)?;
            consumed += taken;
            name
        } else {
            self.resolve(index)?.name.clone()
        };

        let (taken, value) = StringLiteral::decode_octets_into(&input[consumed..], 7, scratch)?;
        consumed += taken;

        Ok((consumed, HeaderField::new(name, value)))
    }

    /// Sets the ceiling the peer's encoder is held to from now on, which is
    /// the largest capacity it may then update the table to.
    ///
    /// Call it once the peer has the new ceiling: in HTTP/2, when the
    /// `SETTINGS` frame carrying `SETTINGS_HEADER_TABLE_SIZE` is acknowledged
    /// (RFC 9113 §6.5.3). Until then the peer goes on encoding against the
    /// ceiling before, and a decoder held to the new one early would refuse
    /// updates the peer may still send.
    ///
    /// The table itself is left as it is. Only the peer's encoder resizes it
    /// (RFC 7541 §4.2): evicting here would drop entries the peer still
    /// believes are there. When the table is larger than the new ceiling, the
    /// next block has to open with a capacity update that brings it under, or
    /// it is refused with [`Error::MissingCapacityUpdate`].
    pub fn set_max_capacity(&mut self, max_capacity: usize) {
        self.max_capacity = max_capacity;
    }

    /// The ceiling the peer's encoder is held to.
    pub fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// The table as rebuilt from the blocks decoded so far.
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.dynamic_table
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}
