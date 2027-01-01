//! QPACK, the field compression format HTTP/3 uses.
//!
//! QPACK is HPACK adapted to a transport that may deliver streams out of
//! order. HPACK can index the previous block because TCP guarantees the peer
//! read it; QUIC gives no such promise, so QPACK splits the work in two:
//!
//! - Table updates travel on their own unidirectional encoder stream, as
//!   [`EncoderInstruction`]s, and are acknowledged on a decoder stream as
//!   [`DecoderInstruction`]s.
//! - Field blocks on request streams reference the table by *absolute* index
//!   and declare, up front, how many insertions the decoder must have seen to
//!   read them.
//!
//! When a block arrives before the insertions it depends on, the decoder is
//! *blocked*: it reports [`Error::Blocked`] and the caller holds the block
//! until the encoder stream catches up. Bound that wait, since a peer that
//! never sends the insertions would otherwise pin the stream open forever.
//!
//! This [`Encoder`] only references dynamic entries it knows the peer has
//! acknowledged, so the blocks it produces never block the peer's decoder.
//!
//! The vocabulary and wire primitives — [`HeaderField`], [`fields::Integer`],
//! [`fields::StringLiteral`], [`fields::StaticIndex`] — are shared with HPACK
//! and live in [`fields`].
//!
//! [`fields`]: crate::codecs::fields

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::OnceLock;

use bytes::BytesMut;

use crate::codecs::fields::{self, HeaderField, Integer, StaticIndex, StringLiteral};
use crate::codecs::huffman;
use crate::codecs::table::Table;
use crate::helpers::octets::Octets;
use crate::helpers::text::Text;

/// The static table, and the reverse index over it.
///
/// The mirror of [`crate::codecs::hpack::StaticTable`], differing only in
/// that QPACK indexes from 0 where HPACK indexes from 1.
pub struct StaticTable;

impl StaticTable {
    /// The static table, indexed from 0.
    pub fn entries() -> &'static [HeaderField; 99] {
        static STATIC_TABLE: OnceLock<[HeaderField; 99]> = OnceLock::new();
        STATIC_TABLE.get_or_init(|| {
            [
                (":authority", ""),                                                                   // 0
                (":path", "/"),                                                                       // 1
                ("age", "0"),                                                                         // 2
                ("content-disposition", ""),                                                          // 3
                ("content-length", "0"),                                                              // 4
                ("cookie", ""),                                                                       // 5
                ("date", ""),                                                                         // 6
                ("etag", ""),                                                                         // 7
                ("if-modified-since", ""),                                                            // 8
                ("if-none-match", ""),                                                                // 9
                ("last-modified", ""),                                                                // 10
                ("link", ""),                                                                         // 11
                ("location", ""),                                                                     // 12
                ("referer", ""),                                                                      // 13
                ("set-cookie", ""),                                                                   // 14
                (":method", "CONNECT"),                                                               // 15
                (":method", "DELETE"),                                                                // 16
                (":method", "GET"),                                                                   // 17
                (":method", "HEAD"),                                                                  // 18
                (":method", "OPTIONS"),                                                               // 19
                (":method", "POST"),                                                                  // 20
                (":method", "PUT"),                                                                   // 21
                (":scheme", "http"),                                                                  // 22
                (":scheme", "https"),                                                                 // 23
                (":status", "103"),                                                                   // 24
                (":status", "200"),                                                                   // 25
                (":status", "304"),                                                                   // 26
                (":status", "404"),                                                                   // 27
                (":status", "503"),                                                                   // 28
                ("accept", "*/*"),                                                                    // 29
                ("accept", "application/dns-message"),                                                // 30
                ("accept-encoding", "gzip, deflate, br"),                                             // 31
                ("accept-ranges", "bytes"),                                                           // 32
                ("access-control-allow-headers", "cache-control"),                                    // 33
                ("access-control-allow-headers", "content-type"),                                     // 34
                ("access-control-allow-origin", "*"),                                                 // 35
                ("cache-control", "max-age=0"),                                                       // 36
                ("cache-control", "max-age=2592000"),                                                 // 37
                ("cache-control", "max-age=604800"),                                                  // 38
                ("cache-control", "no-cache"),                                                        // 39
                ("cache-control", "no-store"),                                                        // 40
                ("cache-control", "public, max-age=31536000"),                                        // 41
                ("content-encoding", "br"),                                                           // 42
                ("content-encoding", "gzip"),                                                         // 43
                ("content-type", "application/dns-message"),                                          // 44
                ("content-type", "application/javascript"),                                           // 45
                ("content-type", "application/json"),                                                 // 46
                ("content-type", "application/x-www-form-urlencoded"),                                // 47
                ("content-type", "image/gif"),                                                        // 48
                ("content-type", "image/jpeg"),                                                       // 49
                ("content-type", "image/png"),                                                        // 50
                ("content-type", "text/css"),                                                         // 51
                ("content-type", "text/html; charset=utf-8"),                                         // 52
                ("content-type", "text/plain"),                                                       // 53
                ("content-type", "text/plain;charset=utf-8"),                                         // 54
                ("range", "bytes=0-"),                                                                // 55
                ("strict-transport-security", "max-age=31536000"),                                    // 56
                ("strict-transport-security", "max-age=31536000; includesubdomains"),                 // 57
                ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),        // 58
                ("vary", "accept-encoding"),                                                          // 59
                ("vary", "origin"),                                                                   // 60
                ("x-content-type-options", "nosniff"),                                                // 61
                ("x-xss-protection", "1; mode=block"),                                                // 62
                (":status", "100"),                                                                   // 63
                (":status", "204"),                                                                   // 64
                (":status", "206"),                                                                   // 65
                (":status", "302"),                                                                   // 66
                (":status", "400"),                                                                   // 67
                (":status", "403"),                                                                   // 68
                (":status", "421"),                                                                   // 69
                (":status", "425"),                                                                   // 70
                (":status", "500"),                                                                   // 71
                ("accept-language", ""),                                                              // 72
                ("access-control-allow-credentials", "FALSE"),                                        // 73
                ("access-control-allow-credentials", "TRUE"),                                         // 74
                ("access-control-allow-headers", "*"),                                                // 75
                ("access-control-allow-methods", "get"),                                              // 76
                ("access-control-allow-methods", "get, post, options"),                               // 77
                ("access-control-allow-methods", "options"),                                          // 78
                ("access-control-expose-headers", "content-length"),                                  // 79
                ("access-control-request-headers", "content-type"),                                   // 80
                ("access-control-request-method", "get"),                                             // 81
                ("access-control-request-method", "post"),                                            // 82
                ("alt-svc", "clear"),                                                                 // 83
                ("authorization", ""),                                                                // 84
                ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), // 85
                ("early-data", "1"),                                                                  // 86
                ("expect-ct", ""),                                                                    // 87
                ("forwarded", ""),                                                                    // 88
                ("if-range", ""),                                                                     // 89
                ("origin", ""),                                                                       // 90
                ("purpose", "prefetch"),                                                              // 91
                ("server", ""),                                                                       // 92
                ("timing-allow-origin", "*"),                                                         // 93
                ("upgrade-insecure-requests", "1"),                                                   // 94
                ("user-agent", ""),                                                                   // 95
                ("x-forwarded-for", ""),                                                              // 96
                ("x-frame-options", "deny"),                                                          // 97
                ("x-frame-options", "sameorigin"),                                                    // 98
            ]
            .map(|(name, value)| HeaderField::new(name, value))
        })
    }

    /// The entry at `index`, or `None` past the end of the table.
    ///
    /// The index is taken as the wire carries it, so one too large for the
    /// address space is out of range rather than truncated onto an entry.
    pub fn get(index: u64) -> Option<&'static HeaderField> {
        Self::entries().get(usize::try_from(index).ok()?)
    }

    /// The reverse index over the QPACK static table, built on first use.
    pub fn index() -> &'static StaticIndex {
        static INDEX: OnceLock<StaticIndex> = OnceLock::new();
        INDEX.get_or_init(|| StaticIndex::new(StaticTable::entries(), 0))
    }

    /// Finds a field in the static table.
    ///
    /// The flag says whether the value matched too; `false` means the index names
    /// the field name only.
    pub fn find(field: &HeaderField) -> Option<(u64, bool)> {
        let (named, exact) = StaticTable::index().lookup(&field.name, &field.value);

        match (exact, named) {
            (Some(index), _) => Some((index as u64, true)),
            (None, Some(index)) => Some((index as u64, false)),
            (None, None) => None,
        }
    }
}

/// The table of fields built up over one direction of a connection.
///
/// Unlike the HPACK table this counts insertions for their whole life, so an
/// entry keeps one absolute index no matter what is inserted after it. That is
/// what lets a field block name an entry without knowing how far the table has
/// moved on by the time it is read.
pub struct DynamicTable {
    table: Table,
    inserted_count: u64,
}

impl DynamicTable {
    /// The capacity assumed before the peer's settings arrive.
    ///
    /// Zero, so that nothing is inserted until the peer has said how much table
    /// it is willing to keep.
    pub const DEFAULT_CAPACITY: usize = 0;

    /// An empty table holding at most `capacity` octets, searched from end
    /// to end; see [`DynamicTable::indexed_by_field`].
    pub fn new(capacity: usize) -> Self {
        Self { table: Table::new(capacity), inserted_count: 0 }
    }

    /// An empty table holding at most `capacity` octets that keeps an index
    /// of its fields ([`Table::indexed`]), for an encoder, which searches it
    /// for every field it encodes.
    pub fn indexed_by_field(capacity: usize) -> Self {
        Self { table: Table::indexed(capacity), inserted_count: 0 }
    }

    /// Inserts a field, evicting from the back to make room, and returns its
    /// absolute index.
    ///
    /// `None`, with nothing evicted and nothing counted, when the field could
    /// not fit even in an empty table: RFC 9204 §3.2.2 makes such an entry an
    /// error rather than something a table quietly drops.
    pub fn insert(&mut self, field: HeaderField) -> Option<u64> {
        if !self.table.insert(field) {
            return None;
        }

        self.inserted_count += 1;
        Some(self.inserted_count - 1)
    }

    /// Whether a field could ever fit in the table as it is sized now.
    pub fn fits(&self, field: &HeaderField) -> bool {
        self.table.fits(field)
    }

    /// The absolute index of the oldest entry still held.
    ///
    /// Entries are evicted from the far end, so this is what the next eviction
    /// would take.
    pub fn oldest(&self) -> u64 {
        self.inserted_count - self.table.len() as u64
    }

    /// Whether a field can be inserted without evicting anything at or above
    /// `floor`.
    ///
    /// RFC 9204 §2.1.1: an encoder must not evict an entry that is not
    /// evictable — one whose insertion the peer has not acknowledged, or one a
    /// field section still in flight references — since the peer's decoder
    /// evicts on the same schedule and would be left unable to resolve it.
    /// `floor` is the lowest absolute index that is not evictable, which
    /// [`Encoder::evictable`] works out; pass [`u64::MAX`] where every entry
    /// is.
    pub fn admits(&self, field: &HeaderField, floor: u64) -> bool {
        if !self.fits(field) {
            return false;
        }

        let size = field.size();
        let mut held = self.table.size();

        // The entries are walked from the far end, which is the order they
        // would be evicted in, so the absolute index climbs from the oldest.
        for (absolute, entry) in (self.oldest()..).zip(self.table.iter().rev()) {
            if held + size <= self.table.capacity() {
                break;
            }

            if absolute >= floor {
                return false;
            }

            held -= entry.size();
        }

        held + size <= self.table.capacity()
    }

    /// How many octets the entries at or above `floor` account for.
    ///
    /// Eviction takes the oldest entry first, so when nothing at or above
    /// `floor` may be evicted, this is the smallest the table can shrink to.
    pub fn held_from(&self, floor: u64) -> usize {
        (self.oldest()..).zip(self.table.iter().rev()).filter(|(absolute, _)| *absolute >= floor).map(|(_, entry)| entry.size()).sum()
    }

    /// The entry at an absolute index, or `None` when it has been evicted or
    /// was never inserted.
    pub fn get(&self, absolute_index: u64) -> Option<&HeaderField> {
        let offset = self.inserted_count.checked_sub(absolute_index.checked_add(1)?)?;
        self.table.get(usize::try_from(offset).ok()?)
    }

    /// Changes the capacity, evicting until the table is under it.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.table.set_capacity(capacity);
    }

    /// The absolute index for one counted back from the most recent insertion.
    ///
    /// This is how the encoder stream names entries, since it is read in the
    /// order it was written.
    pub fn relative(&self, index: u64) -> Option<u64> {
        self.inserted_count.checked_sub(index.checked_add(1)?)
    }

    /// The absolute index for one counted back from `base`.
    ///
    /// This is how a field block names entries that were already in the table
    /// when the block was written.
    pub fn indexed(&self, base: u64, index: u64) -> Option<u64> {
        base.checked_sub(index.checked_add(1)?).filter(|absolute| *absolute < self.inserted_count)
    }

    /// The absolute index for one counted forward from `base`.
    ///
    /// This is how a field block names entries inserted while the block itself
    /// was being written.
    pub fn post_base(&self, base: u64, index: u64) -> Option<u64> {
        base.checked_add(index).filter(|absolute| *absolute < self.inserted_count)
    }

    /// Finds the best reference below `below` and whether an exact copy exists
    /// at all.
    ///
    /// `below` is the peer's known received count: entries at or above it may
    /// not be referenced without blocking the peer. The returned reference is
    /// the best referenceable one — an exact match where there is one, and a
    /// name-only match otherwise, its flag saying which. The second answer
    /// reports an exact match anywhere in the table, acknowledged or not,
    /// which is what decides whether inserting the field again is worth it.
    pub fn probe(&self, field: &HeaderField, below: u64) -> (Option<(u64, bool)>, bool) {
        self.table.find_below(field, below)
    }

    /// Finds the best absolute index for a field in the dynamic table.
    ///
    /// The flag says whether the value matched too.
    pub fn find(&self, field: &HeaderField) -> Option<(u64, bool)> {
        let (offset, exact) = self.table.find(field)?;
        let absolute = self.inserted_count.checked_sub(offset as u64 + 1)?;
        Some((absolute, exact))
    }

    /// How many entries have ever been inserted, evictions included.
    ///
    /// Absolute indices are numbered against this, so it never decreases.
    pub fn inserted_count(&self) -> u64 {
        self.inserted_count
    }

    /// How many octets the entries account for, [`HeaderField::OVERHEAD`] included.
    pub fn size(&self) -> usize {
        self.table.size()
    }

    /// The current capacity.
    pub fn capacity(&self) -> usize {
        self.table.capacity()
    }

    /// How many entries the table holds right now.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the table holds no entries.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}

/// Why a field block or an instruction would not decode.
///
/// Only [`Error::Blocked`] is recoverable: it means the block arrived ahead of
/// the insertions it depends on and should be tried again once the encoder
/// stream has caught up. The rest are fatal to the connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// An absolute index addresses no entry.
    IndexOutOfRange(u64),
    /// An integer would not fit in 64 bits.
    IntegerOverflow,
    /// A capacity update asks for more than was advertised.
    InvalidCapacityUpdate,
    /// The required insert count could not have come from a working encoder.
    InvalidInsertCount,
    /// The delta base places the base below zero.
    InvalidBase,
    /// An entry is larger than the whole dynamic table.
    EntryTooLarge,
    /// A single buffered instruction grew past the permitted size.
    InstructionTooLarge,
    /// More streams are blocked than this end said it would support.
    TooManyBlockedStreams,
    /// A representation runs past the end of the block.
    Incomplete,
    /// The block depends on insertions that have not arrived yet.
    ///
    /// Hold the block and decode it again once more of the encoder stream has
    /// been fed in. Not an error the connection should be torn down over.
    Blocked,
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
    DecodedSizeExceeded,
    /// An Insert Count Increment of zero, or one that acknowledges more
    /// insertions than the encoder has made (RFC 9204 §4.4.3).
    InvalidIncrement,
    /// A Section Acknowledgment for a stream with no section waiting on one
    /// (RFC 9204 §4.4.1).
    UnexpectedAcknowledgment,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange(index) => write!(f, "absolute index {index} is out of range"),
            Self::IntegerOverflow => write!(f, "integer representation overflowed"),
            Self::InvalidCapacityUpdate => write!(f, "dynamic table capacity update exceeds the negotiated limit"),
            Self::InvalidInsertCount => write!(f, "required insert count could not have been produced by an encoder"),
            Self::InvalidBase => write!(f, "delta base places the base below zero"),
            Self::EntryTooLarge => write!(f, "entry is larger than the dynamic table capacity"),
            Self::InstructionTooLarge => write!(f, "a single instruction exceeds the permitted size"),
            Self::TooManyBlockedStreams => write!(f, "more streams are blocked than were advertised"),
            Self::DecodedSizeExceeded => write!(f, "decoded header list exceeds the permitted size"),
            Self::Incomplete => write!(f, "representation ends before the block does"),
            Self::Blocked => write!(f, "decoding is blocked on a pending dynamic table insertion"),
            Self::Huffman(err) => write!(f, "huffman error: {err}"),
            Self::InvalidName => write!(f, "field name is not UTF-8"),
            Self::InvalidIncrement => write!(f, "insert count increment is zero or exceeds the insertions made"),
            Self::UnexpectedAcknowledgment => write!(f, "section acknowledgment for a stream with no outstanding section"),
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

/// An instruction the encoder sends on its unidirectional stream.
///
/// These are what change the decoder's dynamic table. They travel apart from
/// the field blocks that reference them, which is the whole point: a block can
/// go out without waiting for the table update it depends on to be read.
#[derive(Debug, PartialEq, Eq)]
pub enum EncoderInstruction {
    /// Resize the dynamic table, within what the decoder advertised.
    SetDynamicTableCapacity {
        /// The new capacity in octets.
        capacity: usize,
    },
    /// Insert a field whose name is taken from an existing entry.
    InsertWithNameReference {
        /// Whether `name_index` addresses the static table.
        from_static: bool,
        /// The entry the name comes from; relative to the most recent
        /// insertion when it addresses the dynamic table.
        name_index: u64,
        /// The value, spelled out.
        value: Vec<u8>,
    },
    /// Insert a field, spelling out both name and value.
    InsertWithLiteralName {
        /// The field name.
        name: Vec<u8>,
        /// The field value.
        value: Vec<u8>,
    },
    /// Re-insert an existing entry, so it survives eviction of the original.
    Duplicate {
        /// The entry to copy, counted back from the most recent insertion.
        index: u64,
    },
}

impl EncoderInstruction {
    /// Encodes the instruction.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// [`EncoderInstruction::encode`], appending to a buffer the caller owns.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::SetDynamicTableCapacity { capacity } => {
                Integer::encode(out, *capacity as u64, 5, 0x20);
            }

            Self::InsertWithNameReference { from_static, name_index, value } => {
                Integer::encode(out, *name_index, 6, 0x80 | u8::from(*from_static) << 6);
                StringLiteral::encode_shorter(out, value, 7, 0x00);
            }

            Self::InsertWithLiteralName { name, value } => {
                StringLiteral::encode_shorter(out, name, 5, 0x40);
                StringLiteral::encode_shorter(out, value, 7, 0x00);
            }

            Self::Duplicate { index } => Integer::encode(out, *index, 5, 0x00),
        }
    }

    /// Reads one instruction, returning how many octets it took.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Incomplete`] when the instruction is not all there
    /// yet, which is the signal to wait for more of the stream rather than to
    /// fail the connection. Otherwise as [`Integer::decode`] and
    /// [`StringLiteral::decode`], whose errors are fatal.
    pub fn decode(input: &[u8]) -> Result<(usize, Self), Error> {
        let first = *input.first().ok_or(Error::Incomplete)?;

        if first & 0x80 != 0 {
            let (mut consumed, name_index) = Integer::decode(input, 6)?;
            let (taken, value) = StringLiteral::decode(&input[consumed..], 7)?;
            consumed += taken;

            return Ok((consumed, Self::InsertWithNameReference { from_static: first & 0x40 != 0, name_index, value }));
        }

        if first & 0x40 != 0 {
            let (mut consumed, name) = StringLiteral::decode(input, 5)?;
            let (taken, value) = StringLiteral::decode(&input[consumed..], 7)?;
            consumed += taken;

            return Ok((consumed, Self::InsertWithLiteralName { name, value }));
        }

        if first & 0x20 != 0 {
            // A capacity past what the address space can hold is past any
            // maximum this end could have advertised; truncating it to fit
            // would read a different, smaller one.
            let (consumed, capacity) = Integer::decode(input, 5)?;
            let capacity = usize::try_from(capacity).map_err(|_| Error::InvalidCapacityUpdate)?;
            return Ok((consumed, Self::SetDynamicTableCapacity { capacity }));
        }

        let (consumed, index) = Integer::decode(input, 5)?;
        Ok((consumed, Self::Duplicate { index }))
    }

    /// How many octets must have arrived before the instruction at the front
    /// of `input` is worth decoding again, as far as its lengths that have
    /// arrived say.
    ///
    /// For an instruction [`EncoderInstruction::decode`] answered
    /// [`Error::Incomplete`]: its strings are not decoded, so a peer that
    /// sends one a few octets at a time does not have it decoded from the
    /// start every time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InstructionTooLarge`] when a length does not fit the
    /// address space, and otherwise as [`Integer::decode`].
    pub fn wanted(input: &[u8]) -> Result<usize, Error> {
        let more = input.len() + 1;
        let string = |start: usize, prefix_bits: u8| -> Result<usize, Error> {
            let (prefix, length) = match input.get(start..).map(|rest| Integer::decode(rest, prefix_bits)) {
                Some(Ok(decoded)) => decoded,
                Some(Err(fields::Error::Incomplete)) | None => return Ok(more.max(start + 1)),
                Some(Err(error)) => return Err(error.into()),
            };

            usize::try_from(length).ok().and_then(|length| length.checked_add(start + prefix)).ok_or(Error::InstructionTooLarge)
        };

        let first = *input.first().ok_or(Error::Incomplete)?;
        let value = match first {
            _ if first & 0x80 != 0 => match Integer::decode(input, 6) {
                Ok((consumed, _)) => consumed,
                Err(fields::Error::Incomplete) => return Ok(more),
                Err(error) => return Err(error.into()),
            },
            _ if first & 0x40 != 0 => match string(0, 5)? {
                name if name > input.len() => return Ok(name),
                name => name,
            },
            _ => return Ok(more),
        };

        string(value, 7)
    }
}

/// An instruction the decoder sends back on its unidirectional stream.
///
/// These tell the encoder what the decoder has actually taken in, which is
/// what lets the encoder know which entries are safe to reference without
/// blocking the peer.
#[derive(Debug, PartialEq, Eq)]
pub enum DecoderInstruction {
    /// A field section on this stream was decoded.
    SectionAcknowledgment {
        /// The stream the section arrived on.
        stream_id: u64,
    },
    /// This stream was abandoned, so its sections will never be acknowledged.
    StreamCancellation {
        /// The stream that was abandoned.
        stream_id: u64,
    },
    /// This many further insertions have been taken in.
    InsertCountIncrement {
        /// How many entries were added since the last report.
        increment: u64,
    },
}

impl DecoderInstruction {
    /// Encodes the instruction.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// [`DecoderInstruction::encode`], appending to a buffer the caller owns.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::SectionAcknowledgment { stream_id } => Integer::encode(out, *stream_id, 7, 0x80),
            Self::StreamCancellation { stream_id } => Integer::encode(out, *stream_id, 6, 0x40),
            Self::InsertCountIncrement { increment } => Integer::encode(out, *increment, 6, 0x00),
        }
    }

    /// Reads one instruction, returning how many octets it took.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Incomplete`] when the instruction is not all there
    /// yet, which is the signal to wait for more of the stream. Otherwise as
    /// [`Integer::decode`], whose errors are fatal.
    pub fn decode(input: &[u8]) -> Result<(usize, Self), Error> {
        let first = *input.first().ok_or(Error::Incomplete)?;

        if first & 0x80 != 0 {
            let (consumed, stream_id) = Integer::decode(input, 7)?;
            return Ok((consumed, Self::SectionAcknowledgment { stream_id }));
        }

        if first & 0x40 != 0 {
            let (consumed, stream_id) = Integer::decode(input, 6)?;
            return Ok((consumed, Self::StreamCancellation { stream_id }));
        }

        let (consumed, increment) = Integer::decode(input, 6)?;
        Ok((consumed, Self::InsertCountIncrement { increment }))
    }
}

/// The prefix a field section opens with: the Required Insert Count and the
/// Base the block's indices are read against.
pub struct Prefix;

impl Prefix {
    /// The most entries a table of this capacity could ever hold.
    ///
    /// Each entry costs at least [`HeaderField::OVERHEAD`], so this is a ceiling
    /// whatever the fields are. It sets the modulus the required insert count is
    /// encoded against.
    pub fn max_entries(max_capacity: usize) -> u64 {
        (max_capacity / HeaderField::OVERHEAD) as u64
    }

    /// The index a field block uses to name an absolute entry, counted back from `base`.
    pub fn relative(base: u64, absolute: u64) -> u64 {
        base.saturating_sub(absolute).saturating_sub(1)
    }

    /// Encodes the required insert count that leads a field block.
    ///
    /// The count is sent modulo twice [`Prefix::max_entries`] rather than in full, because
    /// the full value grows without bound over a long connection while the window
    /// of counts a decoder could plausibly be at does not. Zero means the block
    /// references no dynamic entry and so can never block.
    pub fn encode_insert_count(required: u64, max_capacity: usize) -> u64 {
        let full_range = 2 * Prefix::max_entries(max_capacity);
        if required == 0 || full_range == 0 {
            return 0;
        }

        required % full_range + 1
    }

    /// Recovers the required insert count from its wrapped form.
    ///
    /// `inserted` is how many entries this decoder has taken in, which is what
    /// pins the wrapped value to the one window it could have come from.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInsertCount`] when the value could not have been
    /// produced by a working encoder — either it is outside the window, or the
    /// table has no capacity for a dynamic reference at all.
    pub fn decode_insert_count(encoded: u64, inserted: u64, max_capacity: usize) -> Result<u64, Error> {
        if encoded == 0 {
            return Ok(0);
        }

        let full_range = 2 * Prefix::max_entries(max_capacity);
        if full_range == 0 || encoded > full_range {
            return Err(Error::InvalidInsertCount);
        }

        let max_value = inserted.saturating_add(Prefix::max_entries(max_capacity));
        let max_wrapped = max_value / full_range * full_range;

        let mut required = max_wrapped.saturating_add(encoded).saturating_sub(1);
        if required > max_value {
            if required <= full_range {
                return Err(Error::InvalidInsertCount);
            }
            required -= full_range;
        }

        if required == 0 {
            return Err(Error::InvalidInsertCount);
        }

        Ok(required)
    }
}

/// One field section an [`Encoder`] has sent and is still waiting on.
///
/// What is kept is what the table may not forget while the section is in
/// flight: the entries it names run from [`Section::floor`] up to, but not
/// including, [`Section::required`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// The stream the section went out on, which is what acknowledges it.
    pub stream_id: u64,
    /// The insert count the peer's decoder needs before it can read the
    /// section.
    pub required: u64,
    /// The lowest absolute index the section names, or [`u64::MAX`] when it
    /// names no dynamic entry.
    pub floor: u64,
}

/// The sending half of one direction of a connection.
///
/// The encoder only references dynamic entries the peer has acknowledged, so
/// the blocks it produces never leave the peer's decoder blocked. It tracks
/// the sections it is still waiting on, and once
/// [`Encoder::set_max_outstanding_sections`] of them are outstanding it stops
/// using the dynamic table at all rather than letting that list grow.
pub struct Encoder {
    dynamic_table: DynamicTable,
    known_received_count: u64,
    max_capacity: usize,
    capacity_limit: usize,
    max_outstanding_sections: usize,
    max_instruction_size: usize,
    sections: fields::FieldMap<u64, VecDeque<Section>>,
    outstanding: usize,
    floors: BTreeMap<u64, usize>,
    section_floor: u64,
    idle_capacity: usize,
    stream_out: Vec<u8>,
    stream_recv: BytesMut,
    matches: Vec<Option<(bool, u64, bool)>>,
}

impl Encoder {
    /// The capacity this encoder is willing to keep, whatever the peer permits.
    pub const DEFAULT_CAPACITY_LIMIT: usize = 4096;

    /// The unacknowledged sections an encoder tracks until told otherwise.
    pub const DEFAULT_MAX_OUTSTANDING_SECTIONS: usize = 512;

    /// The size a single buffered instruction may grow to until told otherwise.
    pub const DEFAULT_MAX_INSTRUCTION_SIZE: usize = 64 * 1024;

    /// The size the encoder stream buffer may keep while idle until told
    /// otherwise.
    pub const DEFAULT_IDLE_CAPACITY: usize = 64 * 1024;

    /// An encoder with an empty table, which stays empty until the peer's
    /// settings raise [`DynamicTable::DEFAULT_CAPACITY`].
    pub fn new() -> Self {
        Self {
            dynamic_table: DynamicTable::indexed_by_field(0),
            known_received_count: 0,
            max_capacity: DynamicTable::DEFAULT_CAPACITY,
            capacity_limit: Self::DEFAULT_CAPACITY_LIMIT,
            max_outstanding_sections: Self::DEFAULT_MAX_OUTSTANDING_SECTIONS,
            idle_capacity: Self::DEFAULT_IDLE_CAPACITY,
            max_instruction_size: Self::DEFAULT_MAX_INSTRUCTION_SIZE,
            sections: fields::FieldMap::default(),
            outstanding: 0,
            floors: BTreeMap::new(),
            section_floor: u64::MAX,
            stream_out: Vec::new(),
            stream_recv: BytesMut::new(),
            matches: Vec::new(),
        }
    }

    /// Bounds how many unacknowledged sections the encoder will track.
    pub fn set_max_outstanding_sections(&mut self, max_sections: usize) {
        self.max_outstanding_sections = max_sections;
    }

    /// Bounds how large a single instruction on the peer's decoder stream may
    /// grow before it is refused.
    pub fn set_max_instruction_size(&mut self, max_size: usize) {
        self.max_instruction_size = max_size;
    }

    /// Queues instructions for this end's encoder stream.
    ///
    /// The octets accumulate on the encoder stream until
    /// [`Encoder::take_encoder_stream`] takes them for sending.
    pub fn queue(&mut self, instructions: &[EncoderInstruction]) {
        for instruction in instructions {
            instruction.encode_into(&mut self.stream_out);
        }
    }

    /// Takes in octets from the peer's decoder stream.
    ///
    /// Partial instructions are buffered until the rest arrives.
    /// Acknowledgements here are what free the encoder to reference more of
    /// its table.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InstructionTooLarge`] when a single instruction grows
    /// past [`Encoder::set_max_instruction_size`], and any other [`Error`]
    /// when one will not decode.
    pub fn on_decoder_stream(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream_recv.extend_from_slice(bytes);

        // Whole instructions are taken off before the size is judged, so the
        // ceiling bounds one instruction still arriving rather than a burst of
        // small ones that came in a single read.
        loop {
            match DecoderInstruction::decode(&self.stream_recv) {
                Ok((consumed, _)) if consumed > self.max_instruction_size => return Err(Error::InstructionTooLarge),
                Ok((consumed, instruction)) => {
                    let _ = self.stream_recv.split_to(consumed);
                    self.on_decoder_instruction(instruction)?;
                }
                Err(Error::Incomplete) => break,
                Err(err) => return Err(err),
            }
        }

        if self.stream_recv.len() > self.max_instruction_size {
            return Err(Error::InstructionTooLarge);
        }

        Ok(())
    }

    /// Bounds how large the encoder stream buffer stays while idle.
    pub fn set_idle_capacity(&mut self, idle_capacity: usize) {
        self.idle_capacity = idle_capacity;
    }

    /// The octets queued for this end's encoder stream.
    ///
    /// Empty when there is nothing to send, which is what a caller polling for
    /// work should test rather than taking the buffer to find out.
    pub fn encoder_stream(&self) -> &[u8] {
        &self.stream_out
    }

    /// Takes the octets queued for this end's encoder stream.
    ///
    /// The buffer goes with them; hand it back to
    /// [`Encoder::reclaim_encoder_stream`] once it has been written out to
    /// have the encoder reuse the allocation.
    pub fn take_encoder_stream(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.stream_out)
    }

    /// Takes a buffer back from [`Encoder::take_encoder_stream`] to be reused.
    ///
    /// It is emptied, and given up rather than kept once it has grown past
    /// [`Encoder::set_idle_capacity`], so a burst of instructions does not
    /// leave its memory attached to an idle encoder. Anything queued while the
    /// caller held it is kept, in order.
    pub fn reclaim_encoder_stream(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();

        if buffer.capacity() > self.idle_capacity {
            buffer.shrink_to(self.idle_capacity / 2);
        }

        buffer.extend_from_slice(&self.stream_out);
        self.stream_out = buffer;
    }

    /// Encodes a field block for `stream_id`.
    ///
    /// Any instructions the peer needs to read the block are queued on the
    /// encoder stream, for [`Encoder::take_encoder_stream`] to send. They do
    /// not have to arrive first — the block carries the insert count it needs,
    /// and the peer will hold it until they do.
    pub fn encode(&mut self, stream_id: u64, headers: &[HeaderField]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 8 + 16);
        self.encode_into(&mut out, stream_id, headers);
        out
    }

    /// [`Encoder::encode`], appending the block to a buffer the caller reuses.
    pub fn encode_into(&mut self, out: &mut Vec<u8>, stream_id: u64, headers: &[HeaderField]) {
        let mut matches = std::mem::take(&mut self.matches);
        matches.clear();

        let mut required = 0;

        // The block being built is not yet a section the peer knows about, so
        // it is tracked here for the length of the loop: an insertion made
        // further down it must not evict an entry a field further up already
        // referenced.
        self.section_floor = u64::MAX;

        for field in headers {
            let (matched, insert) = self.select(field);

            // The reference is recorded before anything is inserted, so that
            // the insertion below sees this field's entry as one it may not
            // evict.
            if let Some((false, absolute, _)) = matched {
                required = required.max(absolute.saturating_add(1));
                self.section_floor = self.section_floor.min(absolute);
            }

            if insert {
                self.insert(field, matched);
            }

            matches.push(matched);
        }

        out.reserve(headers.len() * 8 + 16);
        Integer::encode(out, Prefix::encode_insert_count(required, self.max_capacity), 8, 0x00);
        Integer::encode(out, 0, 7, 0x00);

        for (field, matched) in headers.iter().zip(&matches) {
            self.encode_field(out, field, *matched, required);
        }

        if required > 0 {
            self.track(Section { stream_id, required, floor: self.section_floor });
        }

        self.section_floor = u64::MAX;
        self.matches = matches;
    }

    /// The lowest absolute index any section still in flight names.
    ///
    /// [`u64::MAX`] when none does, which is what leaves the table free to
    /// evict whatever it needs to. Entries at or above this may not be
    /// evicted; see [`DynamicTable::admits`].
    pub fn referenced(&self) -> u64 {
        let floor = self.floors.first_key_value().map_or(u64::MAX, |(floor, _)| *floor);
        floor.min(self.section_floor)
    }

    /// The lowest absolute index that may not be evicted.
    ///
    /// RFC 9204 §2.1.1: an entry becomes evictable only once the peer has
    /// acknowledged its insertion and no section in flight references it. The
    /// first is everything below [`Encoder::known_received_count`], the second
    /// everything below [`Encoder::referenced`]; entries are evicted oldest
    /// first, so the lower of the two is where eviction has to stop.
    pub fn evictable(&self) -> u64 {
        self.referenced().min(self.known_received_count)
    }

    /// Records a section as sent and waiting on its acknowledgement.
    ///
    /// Sections are kept by stream, oldest first, which is the order RFC 9204
    /// §4.4.1 acknowledges them in; their floors are kept apart in order, so
    /// [`Encoder::referenced`] does not walk every section to find the lowest.
    pub fn track(&mut self, section: Section) {
        self.sections.entry(section.stream_id).or_default().push_back(section);
        *self.floors.entry(section.floor).or_default() += 1;
        self.outstanding += 1;
    }

    /// Stops tracking a section, freeing the entries it named for eviction.
    pub fn release(&mut self, section: Section) {
        if let std::collections::btree_map::Entry::Occupied(mut floor) = self.floors.entry(section.floor) {
            *floor.get_mut() -= 1;
            if *floor.get() == 0 {
                floor.remove();
            }
        }

        self.outstanding = self.outstanding.saturating_sub(1);
    }

    /// Picks the reference to use for a field.
    ///
    /// Returns whether the entry is in the static table, its index, and
    /// whether the value matched as well as the name. This is the reference
    /// [`Encoder::encode_into`] would write for the field against the table as
    /// it is now; see [`Encoder::select`].
    pub fn reference(&self, field: &HeaderField) -> Option<(bool, u64, bool)> {
        self.select(field).0
    }

    /// Picks the reference to use for a field, and whether to insert it.
    ///
    /// The reference is as [`Encoder::reference`] returns it. Dynamic entries
    /// the peer has not acknowledged are passed over, so a block never blocks
    /// the peer, and the dynamic table is not used at all once
    /// [`Encoder::set_max_outstanding_sections`] sections are outstanding.
    ///
    /// A field that is not [`HeaderField::indexable`] is never referred to by
    /// a full index, nor inserted: it goes out as a literal with the N bit
    /// (RFC 9204 §4.5.4), its name referenced where the static table has it.
    /// Any other field is worth inserting when the dynamic table is in use and
    /// holds no exact copy of it, acknowledged or not.
    pub fn select(&self, field: &HeaderField) -> (Option<(bool, u64, bool)>, bool) {
        let in_static = StaticTable::find(field);
        let static_name = in_static.map(|(index, _)| (true, index, false));

        if !field.indexable() {
            return (static_name, false);
        }

        if let Some((index, true)) = in_static {
            return (Some((true, index, true)), false);
        }

        if self.outstanding >= self.max_outstanding_sections {
            return (static_name, false);
        }

        let (dynamic, anywhere) = self.dynamic_table.probe(field, self.known_received_count);
        let matched = match dynamic {
            Some((absolute, true)) => Some((false, absolute, true)),
            _ => static_name.or(dynamic.map(|(absolute, _)| (false, absolute, false))),
        };

        (matched, !anywhere)
    }

    /// Adds a field to the table and queues the instruction that tells the
    /// peer to do the same, straight onto the encoder stream.
    ///
    /// A table left larger than [`Encoder::target_capacity`], because shrinking
    /// it would have evicted entries that were not evictable yet, is shrunk
    /// first as far as it now can be, and nothing is inserted until it is
    /// under the target.
    ///
    /// `false` when the field could never fit in the table as it is sized now,
    /// or when making room for it would evict an entry that is not evictable —
    /// see [`Encoder::evictable`]. Nothing is queued either way, and the field
    /// goes out as a literal instead.
    pub fn insert(&mut self, field: &HeaderField, matched: Option<(bool, u64, bool)>) -> bool {
        if self.dynamic_table.capacity() > self.target_capacity() {
            if let Some(instruction) = self.resize() {
                instruction.encode_into(&mut self.stream_out);
            }

            if self.dynamic_table.capacity() > self.target_capacity() {
                return false;
            }
        }

        if !self.dynamic_table.admits(field, self.evictable()) {
            return false;
        }

        let out = &mut self.stream_out;
        match matched {
            Some((from_static, index, _)) => {
                let name_index = if from_static { index } else { self.dynamic_table.inserted_count().saturating_sub(index).saturating_sub(1) };

                Integer::encode(out, name_index, 6, 0x80 | u8::from(from_static) << 6);
                StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);
            }
            None => {
                StringLiteral::encode_shorter(out, field.name.as_bytes(), 5, 0x40);
                StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);
            }
        }

        // `admits` has already said the field fits, so this always inserts.
        self.dynamic_table.insert(field.clone()).is_some()
    }

    /// Writes one field representation against `base`.
    ///
    /// A field that is not [`HeaderField::indexable`] goes out as a literal
    /// with the `N` bit, which RFC 9204 §4.5.4 makes binding on every
    /// intermediary that forwards it; a full match in `matched` is then used
    /// only for its name, since an indexed field line cannot carry the bit.
    pub fn encode_field(&self, out: &mut Vec<u8>, field: &HeaderField, matched: Option<(bool, u64, bool)>, base: u64) {
        let indexable = field.indexable();
        let never = u8::from(!indexable);
        let matched = match matched {
            Some((from_static, index, true)) if !indexable => Some((from_static, index, false)),
            matched => matched,
        };

        match matched {
            Some((true, index, true)) => Integer::encode(out, index, 6, 0xc0),
            Some((false, absolute, true)) => {
                Integer::encode(out, Prefix::relative(base, absolute), 6, 0x80);
            }

            Some((true, index, false)) => {
                Integer::encode(out, index, 4, 0x50 | never << 5);
                StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);
            }
            Some((false, absolute, false)) => {
                Integer::encode(out, Prefix::relative(base, absolute), 4, 0x40 | never << 5);
                StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);
            }

            None => {
                StringLiteral::encode_shorter(out, field.name.as_bytes(), 3, 0x20 | never << 4);
                StringLiteral::encode_shorter(out, field.value.as_bytes(), 7, 0x00);
            }
        }
    }

    /// Takes in one instruction from the peer's decoder stream.
    ///
    /// Acknowledgements are what raise the known received count, and so what
    /// makes further entries safe to reference. They are also the only thing
    /// besides a Stream Cancellation that lets a section's entries be evicted
    /// (RFC 9204 §2.1.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnexpectedAcknowledgment`] for a Section
    /// Acknowledgment on a stream with nothing outstanding, and
    /// [`Error::InvalidIncrement`] for an Insert Count Increment of zero or
    /// one past the insertions this encoder has made. RFC 9204 §4.4 makes
    /// both a connection error of type `QPACK_DECODER_STREAM_ERROR`.
    pub fn on_decoder_instruction(&mut self, instruction: DecoderInstruction) -> Result<(), Error> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment { stream_id } => {
                let sections = self.sections.get_mut(&stream_id).ok_or(Error::UnexpectedAcknowledgment)?;
                let section = sections.pop_front().ok_or(Error::UnexpectedAcknowledgment)?;

                if sections.is_empty() {
                    self.sections.remove(&stream_id);
                }

                self.release(section);
                self.known_received_count = self.known_received_count.max(section.required);
            }

            DecoderInstruction::InsertCountIncrement { increment } => {
                let known = self.known_received_count.checked_add(increment).ok_or(Error::InvalidIncrement)?;

                if increment == 0 || known > self.dynamic_table.inserted_count() {
                    return Err(Error::InvalidIncrement);
                }

                self.known_received_count = known;
            }

            DecoderInstruction::StreamCancellation { stream_id } => self.cancel(stream_id),
        }

        Ok(())
    }

    /// Forgets the sections on a stream that will never be acknowledged.
    ///
    /// Only the peer can say so — through a Stream Cancellation, which
    /// [`Encoder::on_decoder_instruction`] passes here. A stream this end has
    /// finished with may still have its sections in the peer's hands, and the
    /// entries they name must stay until the peer says it is done with them.
    pub fn cancel(&mut self, stream_id: u64) {
        for section in self.sections.remove(&stream_id).into_iter().flatten() {
            self.release(section);
        }
    }

    /// How many sections are still waiting to be acknowledged.
    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// Sets the ceiling the peer advertised, and resizes the table under it.
    ///
    /// The capacity aimed for is [`Encoder::target_capacity`], and the table
    /// is moved toward it as [`Encoder::resize`] does. Returns the instruction
    /// announcing the new capacity, or `None` when it did not change, so
    /// nothing needs saying.
    pub fn set_max_capacity(&mut self, max_capacity: usize) -> Option<EncoderInstruction> {
        self.max_capacity = max_capacity;
        self.resize()
    }

    /// Bounds the capacity this encoder keeps, whatever the peer permits.
    ///
    /// Only ever shrinks the table, as [`Encoder::resize`] does; a limit above
    /// the capacity in use leaves it where it is.
    pub fn set_capacity_limit(&mut self, capacity_limit: usize) -> Option<EncoderInstruction> {
        self.capacity_limit = capacity_limit;

        if self.target_capacity() >= self.dynamic_table.capacity() {
            return None;
        }

        self.resize()
    }

    /// The capacity this encoder aims for: the smaller of what the peer
    /// permits and [`Encoder::capacity_limit`].
    pub fn target_capacity(&self) -> usize {
        self.max_capacity.min(self.capacity_limit)
    }

    /// Moves the table toward [`Encoder::target_capacity`], and returns the
    /// instruction announcing the capacity it reached, or `None` when it did
    /// not change.
    ///
    /// Shrinking evicts, and RFC 9204 §3.2.2 and §4.3.1 forbid a capacity
    /// change that evicts an entry that is not evictable. So the table goes no
    /// lower than what the entries from [`Encoder::evictable`] up account
    /// for; [`Encoder::insert`] carries on from there once acknowledgements
    /// have freed them, and inserts nothing until the target is reached.
    pub fn resize(&mut self) -> Option<EncoderInstruction> {
        let floor = self.dynamic_table.held_from(self.evictable());
        let capacity = self.target_capacity().max(floor);

        if capacity == self.dynamic_table.capacity() {
            return None;
        }

        self.dynamic_table.set_capacity(capacity);
        Some(EncoderInstruction::SetDynamicTableCapacity { capacity })
    }

    /// The capacity this encoder is willing to keep.
    pub fn capacity_limit(&self) -> usize {
        self.capacity_limit
    }

    /// The ceiling the peer advertised.
    pub fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// How many insertions the peer is known to have taken in.
    ///
    /// Entries at or above this are not referenced, since doing so would block
    /// the peer's decoder.
    pub fn known_received_count(&self) -> u64 {
        self.known_received_count
    }

    /// The table as the encoder holds it.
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
/// Field blocks arrive on request streams and table updates on the encoder
/// stream, in no particular order relative to one another. A block that
/// arrives early yields [`Error::Blocked`] and should be decoded again once
/// more of the encoder stream has been fed in through
/// [`Decoder::on_encoder_instruction`].
pub struct Decoder {
    dynamic_table: DynamicTable,
    max_capacity: usize,
    max_decoded_size: usize,
    max_instruction_size: usize,
    max_blocked_streams: usize,
    blocked: fields::FieldMap<u64, u64>,
    acknowledged: u64,
    scratch: Vec<u8>,
    section: usize,
    idle_capacity: usize,
    stream_out: Vec<u8>,
    stream_recv: BytesMut,
    /// How much of the encoder stream must be held before the instruction
    /// at its front is decoded again; see [`EncoderInstruction::wanted`].
    stream_wanted: usize,
}

impl Decoder {
    /// The dynamic table capacity a decoder advertises and is willing to hold.
    pub const DEFAULT_MAX_CAPACITY: usize = 4096;

    /// The decoded field list size a decoder accepts until told otherwise.
    pub const DEFAULT_MAX_DECODED_SIZE: usize = 64 * 1024;

    /// The size a single buffered instruction may grow to until told otherwise.
    pub const DEFAULT_MAX_INSTRUCTION_SIZE: usize = 64 * 1024;

    /// The blocked streams a decoder advertises and holds itself to until told
    /// otherwise.
    pub const DEFAULT_MAX_BLOCKED_STREAMS: usize = 16;

    /// The size the decoder stream buffer may keep while idle until told
    /// otherwise.
    pub const DEFAULT_IDLE_CAPACITY: usize = 64 * 1024;

    /// A decoder permitting up to [`Decoder::DEFAULT_MAX_CAPACITY`], accepting
    /// up to [`Decoder::DEFAULT_MAX_DECODED_SIZE`] of decoded fields.
    ///
    /// The table itself starts at a capacity of zero, as RFC 9204 §3.2.2
    /// requires: the encoder has to size it with Set Dynamic Table Capacity
    /// before it inserts anything.
    pub fn new() -> Self {
        Self {
            dynamic_table: DynamicTable::new(0),
            max_capacity: Self::DEFAULT_MAX_CAPACITY,
            max_decoded_size: Self::DEFAULT_MAX_DECODED_SIZE,
            max_instruction_size: Self::DEFAULT_MAX_INSTRUCTION_SIZE,
            max_blocked_streams: Self::DEFAULT_MAX_BLOCKED_STREAMS,
            blocked: fields::FieldMap::default(),
            acknowledged: 0,
            scratch: Vec::new(),
            section: HeaderField::SECTION_FLOOR,
            idle_capacity: Self::DEFAULT_IDLE_CAPACITY,
            stream_out: Vec::new(),
            stream_recv: BytesMut::new(),
            stream_wanted: 0,
        }
    }

    /// Bounds the decoded size of one field block.
    pub fn set_max_decoded_size(&mut self, max_size: usize) {
        self.max_decoded_size = max_size;
    }

    /// Bounds how large a single instruction on the peer's encoder stream may
    /// grow before it is refused.
    pub fn set_max_instruction_size(&mut self, max_size: usize) {
        self.max_instruction_size = max_size;
    }

    /// Bounds how many streams may be blocked at once, which is what
    /// `SETTINGS_QPACK_BLOCKED_STREAMS` promises the peer.
    pub fn set_max_blocked_streams(&mut self, max_streams: usize) {
        self.max_blocked_streams = max_streams;
    }

    /// Queues instructions for this end's decoder stream.
    ///
    /// The octets accumulate on the decoder stream until
    /// [`Decoder::take_decoder_stream`] takes them for sending.
    pub fn queue(&mut self, instructions: &[DecoderInstruction]) {
        for instruction in instructions {
            instruction.encode_into(&mut self.stream_out);
        }
    }

    /// Takes in octets from the peer's encoder stream.
    ///
    /// Partial instructions are buffered until the rest arrives. Each complete
    /// instruction is applied to the table, and the insertions they made are
    /// acknowledged together: one Insert Count Increment is queued on the
    /// decoder stream however many arrived, as RFC 9204 §2.2.2.3 permits. A
    /// peer that inserts one entry at a time would otherwise be answered one
    /// instruction at a time. An insertion may unblock streams; ask
    /// [`Decoder::unblocked`] afterwards and decode their held blocks again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InstructionTooLarge`] when a single instruction grows
    /// past [`Decoder::set_max_instruction_size`], and otherwise as
    /// [`EncoderInstruction::decode`] and [`Decoder::apply`].
    pub fn on_encoder_stream(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream_recv.extend_from_slice(bytes);
        if self.stream_recv.len() < self.stream_wanted {
            return self.check_instruction_size();
        }

        // Whole instructions are taken off before the size is judged, so the
        // ceiling bounds one instruction still arriving rather than a burst of
        // small ones that came in a single read.
        let applied = loop {
            match EncoderInstruction::decode(&self.stream_recv) {
                Ok((consumed, _)) if consumed > self.max_instruction_size => break Err(Error::InstructionTooLarge),
                Ok((consumed, instruction)) => {
                    let _ = self.stream_recv.split_to(consumed);
                    if let Err(err) = self.apply(instruction) {
                        break Err(err);
                    }
                }
                Err(Error::Incomplete) => break Ok(()),
                Err(err) => break Err(err),
            }
        };

        if let Some(increment) = self.increment() {
            increment.encode_into(&mut self.stream_out);
        }

        applied?;

        self.stream_wanted = match self.stream_recv.is_empty() {
            true => 0,
            false => EncoderInstruction::wanted(&self.stream_recv)?,
        };

        self.check_instruction_size()
    }

    /// Holds the instruction still arriving to
    /// [`Decoder::set_max_instruction_size`].
    fn check_instruction_size(&self) -> Result<(), Error> {
        match self.stream_recv.len() > self.max_instruction_size {
            true => Err(Error::InstructionTooLarge),
            false => Ok(()),
        }
    }

    /// The Insert Count Increment that tells the encoder of every insertion it
    /// has not been told of yet, or `None` when it knows of them all.
    ///
    /// The decoder counts what it has reported, Section Acknowledgments
    /// included, since one of those tells the encoder of every insertion the
    /// section needed (RFC 9204 §2.1.4). Reporting an insertion twice would
    /// lift the encoder's Known Received Count past what it sent, which RFC
    /// 9204 §4.4.3 makes a connection error. The returned instruction is
    /// counted as sent, so it has to be sent.
    pub fn increment(&mut self) -> Option<DecoderInstruction> {
        let inserted = self.dynamic_table.inserted_count();
        let increment = inserted.checked_sub(self.acknowledged).filter(|increment| *increment > 0)?;

        self.acknowledged = inserted;
        Some(DecoderInstruction::InsertCountIncrement { increment })
    }

    /// Bounds how large the decoder stream buffer stays while idle.
    pub fn set_idle_capacity(&mut self, idle_capacity: usize) {
        self.idle_capacity = idle_capacity;
    }

    /// The octets queued for this end's decoder stream.
    ///
    /// Empty when there is nothing to send, which is what a caller polling for
    /// work should test rather than taking the buffer to find out.
    pub fn decoder_stream(&self) -> &[u8] {
        &self.stream_out
    }

    /// Takes the octets queued for this end's decoder stream.
    ///
    /// The buffer goes with them; hand it back to
    /// [`Decoder::reclaim_decoder_stream`] once it has been written out to
    /// have the decoder reuse the allocation.
    pub fn take_decoder_stream(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.stream_out)
    }

    /// Takes a buffer back from [`Decoder::take_decoder_stream`] to be reused.
    ///
    /// It is emptied, and given up rather than kept once it has grown past
    /// [`Decoder::set_idle_capacity`], so a burst of instructions does not
    /// leave its memory attached to an idle decoder. Anything queued while the
    /// caller held it is kept, in order.
    pub fn reclaim_decoder_stream(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();

        if buffer.capacity() > self.idle_capacity {
            buffer.shrink_to(self.idle_capacity / 2);
        }

        buffer.extend_from_slice(&self.stream_out);
        self.stream_out = buffer;
    }

    /// The streams whose held blocks have stopped being blocked.
    ///
    /// A stream leaves the blocked set once its block is decoded again or the
    /// stream is cancelled, not here, so asking twice reports the same streams.
    pub fn unblocked(&self) -> Vec<u64> {
        let mut out = Vec::new();
        self.unblocked_into(&mut out);
        out
    }

    /// [`Decoder::unblocked`], appending to a list the caller reuses.
    pub fn unblocked_into(&self, out: &mut Vec<u64>) {
        let inserted = self.dynamic_table.inserted_count();
        out.extend(self.blocked.iter().filter(|(_, required)| **required <= inserted).map(|(stream_id, _)| *stream_id));
    }

    /// Forgets the blocked state of a stream that was reset or abandoned.
    pub fn cancel(&mut self, stream_id: u64) {
        self.blocked.remove(&stream_id);
    }

    /// How many streams are blocked right now.
    pub fn blocked(&self) -> usize {
        self.blocked.len()
    }

    /// Applies one instruction from the peer's encoder stream and returns the
    /// answer to send back, if the peer should be told.
    ///
    /// [`Decoder::apply`] followed by [`Decoder::increment`]. An insertion
    /// unblocks any block that was waiting on it, so the caller should retry
    /// blocked streams afterwards.
    ///
    /// # Errors
    ///
    /// As [`Decoder::apply`].
    pub fn on_encoder_instruction(&mut self, instruction: EncoderInstruction) -> Result<Option<DecoderInstruction>, Error> {
        self.apply(instruction)?;
        Ok(self.increment())
    }

    /// Applies one instruction from the peer's encoder stream to the table,
    /// leaving the acknowledgement to [`Decoder::increment`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCapacityUpdate`] when the peer asks for more
    /// table than was advertised, [`Error::IndexOutOfRange`] when a name
    /// reference addresses nothing, and [`Error::EntryTooLarge`] when an entry
    /// could not fit in the table at all.
    pub fn apply(&mut self, instruction: EncoderInstruction) -> Result<(), Error> {
        let field = match instruction {
            EncoderInstruction::SetDynamicTableCapacity { capacity } => {
                if capacity > self.max_capacity {
                    return Err(Error::InvalidCapacityUpdate);
                }

                self.dynamic_table.set_capacity(capacity);
                return Ok(());
            }

            EncoderInstruction::InsertWithNameReference { from_static, name_index, value } => {
                let name = if from_static {
                    StaticTable::get(name_index).ok_or(Error::IndexOutOfRange(name_index))?.name.clone()
                } else {
                    let absolute = self.dynamic_table.relative(name_index).ok_or(Error::IndexOutOfRange(name_index))?;
                    self.dynamic_table.get(absolute).ok_or(Error::IndexOutOfRange(absolute))?.name.clone()
                };

                HeaderField::new(name, Octets::from_vec(value))
            }

            EncoderInstruction::InsertWithLiteralName { name, value } => {
                HeaderField::new(Text::from_utf8(&name).ok_or(Error::InvalidName)?, Octets::from_vec(value))
            }

            EncoderInstruction::Duplicate { index } => {
                let absolute = self.dynamic_table.relative(index).ok_or(Error::IndexOutOfRange(index))?;
                self.dynamic_table.get(absolute).ok_or(Error::IndexOutOfRange(absolute))?.clone()
            }
        };

        match self.dynamic_table.insert(field) {
            Some(_) => Ok(()),
            None => Err(Error::EntryTooLarge),
        }
    }

    /// Decodes a field block that arrived on `stream_id`.
    ///
    /// Returns the fields and the acknowledgement to send back, if one is
    /// owed. A block that referenced no dynamic entry needs no acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Blocked`] when the block depends on insertions that
    /// have not arrived — hold it and try again rather than failing the
    /// connection. Every other [`Error`] is fatal.
    pub fn decode(&mut self, stream_id: u64, block: &[u8]) -> Result<(Vec<HeaderField>, Option<DecoderInstruction>), Error> {
        let mut scratch = std::mem::take(&mut self.scratch);
        let decoded = self.decode_into(stream_id, block, &mut scratch);
        self.scratch = scratch;
        decoded
    }

    /// [`Decoder::decode`], decoding through a buffer the caller reuses.
    ///
    /// # Errors
    ///
    /// As [`Decoder::decode`].
    pub fn decode_into(&mut self, stream_id: u64, block: &[u8], scratch: &mut Vec<u8>) -> Result<(Vec<HeaderField>, Option<DecoderInstruction>), Error> {
        let (mut consumed, encoded) = Integer::decode(block, 8)?;
        let required = Prefix::decode_insert_count(encoded, self.dynamic_table.inserted_count(), self.max_capacity)?;

        if required > self.dynamic_table.inserted_count() {
            if !self.blocked.contains_key(&stream_id) && self.blocked.len() >= self.max_blocked_streams {
                return Err(Error::TooManyBlockedStreams);
            }

            self.blocked.insert(stream_id, required);
            return Err(Error::Blocked);
        }

        self.blocked.remove(&stream_id);

        let negative = block.get(consumed).ok_or(Error::Incomplete)? & 0x80 != 0;
        let (taken, delta) = Integer::decode(&block[consumed..], 7)?;
        consumed += taken;

        let base = if negative {
            required.checked_sub(delta.checked_add(1).ok_or(Error::InvalidBase)?).ok_or(Error::InvalidBase)?
        } else {
            required.checked_add(delta).ok_or(Error::IntegerOverflow)?
        };

        let mut headers = Vec::new();
        let mut decoded_size = 0usize;
        let mut rest = &block[consumed..];

        while let Some(first) = rest.first() {
            let (consumed, field) = match first {
                _ if first & 0x80 != 0 => {
                    let (consumed, index) = Integer::decode(rest, 6)?;
                    (consumed, self.resolve(first & 0x40 != 0, base, index, required)?.clone())
                }

                _ if first & 0x40 != 0 => {
                    let (mut consumed, index) = Integer::decode(rest, 4)?;
                    let name = self.resolve(first & 0x10 != 0, base, index, required)?.name.clone();

                    let (taken, value) = StringLiteral::decode_octets_into(&rest[consumed..], 7, scratch)?;
                    consumed += taken;

                    // `01NT`: the N bit is kept on the field, so whoever
                    // forwards it encodes it as a literal too (RFC 9204
                    // §4.5.4). Likewise below for `001N` and `0000N`.
                    (consumed, HeaderField::new(name, value).with_never_indexed(first & 0x20 != 0))
                }

                _ if first & 0x20 != 0 => {
                    let (mut consumed, name) = StringLiteral::decode_text_into(rest, 3, scratch)?;
                    let (taken, value) = StringLiteral::decode_octets_into(&rest[consumed..], 7, scratch)?;
                    consumed += taken;

                    (consumed, HeaderField::new(name, value).with_never_indexed(first & 0x10 != 0))
                }

                _ if first & 0x10 != 0 => {
                    let (consumed, index) = Integer::decode(rest, 4)?;
                    let absolute = self.dynamic_table.post_base(base, index).ok_or(Error::IndexOutOfRange(index))?;
                    Self::within(absolute, required)?;

                    (consumed, self.dynamic_table.get(absolute).ok_or(Error::IndexOutOfRange(absolute))?.clone())
                }

                _ => {
                    let (mut consumed, index) = Integer::decode(rest, 3)?;
                    let absolute = self.dynamic_table.post_base(base, index).ok_or(Error::IndexOutOfRange(index))?;
                    Self::within(absolute, required)?;
                    let name = self.dynamic_table.get(absolute).ok_or(Error::IndexOutOfRange(absolute))?.name.clone();

                    let (taken, value) = StringLiteral::decode_octets_into(&rest[consumed..], 7, scratch)?;
                    consumed += taken;

                    (consumed, HeaderField::new(name, value).with_never_indexed(first & 0x08 != 0))
                }
            };

            decoded_size += field.size();
            if decoded_size > self.max_decoded_size {
                return Err(Error::DecodedSizeExceeded);
            }

            if headers.is_empty() {
                headers.reserve(HeaderField::section_hint(self.section));
            }

            headers.push(field);
            rest = &rest[consumed..];
        }

        // An acknowledgement tells the encoder of every insertion the section
        // needed, so those are not reported again; see [`Decoder::increment`].
        let acknowledgment = (required > 0).then_some(DecoderInstruction::SectionAcknowledgment { stream_id });
        self.acknowledged = self.acknowledged.max(required);

        self.section = headers.len();
        Ok((headers, acknowledgment))
    }

    /// The entry a field line in a block declaring `required` as its Required
    /// Insert Count references, from the static table when `from_static` is
    /// set and otherwise from the dynamic table, `index` taken relative to
    /// `base` (RFC 9204 §3.2.5).
    ///
    /// A reference made outside any block, which no Required Insert Count
    /// bounds, passes `u64::MAX`. A line that names only the field name takes
    /// `name` from the entry: the entry is lent rather than copied so that it
    /// need not copy the value as well.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfRange`] when the index addresses no entry,
    /// or one at or above `required`, which RFC 9204 §2.2.3 forbids a block
    /// to name.
    pub fn resolve(&self, from_static: bool, base: u64, index: u64, required: u64) -> Result<&HeaderField, Error> {
        if from_static {
            return StaticTable::get(index).ok_or(Error::IndexOutOfRange(index));
        }

        let absolute = self.dynamic_table.indexed(base, index).ok_or(Error::IndexOutOfRange(index))?;
        Self::within(absolute, required)?;
        self.dynamic_table.get(absolute).ok_or(Error::IndexOutOfRange(absolute))
    }

    /// Checks that a block declaring `required` as its Required Insert Count
    /// may name the entry at `absolute`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfRange`] when `absolute` is at or above
    /// `required`, which RFC 9204 §2.2.3 forbids.
    pub fn within(absolute: u64, required: u64) -> Result<(), Error> {
        match absolute < required {
            true => Ok(()),
            false => Err(Error::IndexOutOfRange(absolute)),
        }
    }

    /// Sets the ceiling this end advertises, above which the peer may not size
    /// the table.
    ///
    /// The table itself is left as it is: only the peer's encoder resizes it,
    /// with Set Dynamic Table Capacity (RFC 9204 §3.2.2), and evicting here
    /// would drop entries the encoder still believes are there. HTTP/3
    /// advertises the ceiling once, before the table holds anything, so the
    /// two never disagree in practice.
    pub fn set_max_capacity(&mut self, max_capacity: usize) {
        self.max_capacity = max_capacity;
    }

    /// The table as rebuilt from the encoder stream so far.
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.dynamic_table
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}
