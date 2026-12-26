//! The HTTP/3 frame layer and stream typing: RFC 9114 §7 and §6.2.
//!
//! Frames on and off the wire, and nothing else. There is no connection here,
//! no QUIC and no state machine — [`Frame::parse`] takes octets out of a buffer,
//! [`FrameReader`] reads them off a stream as they arrive, and
//! [`Frame::encode_into`] puts them back, so this module can be read,
//! tested and used on its own the way [`hpack`] and [`qpack`] can. It is the
//! HTTP/3 counterpart of [`h2::frames`], and is arranged the same way.
//!
//! [`StreamKind`] is the unidirectional stream typing of §6.2, and [`Settings`]
//! the parameter set the two ends exchange, kept here because a SETTINGS frame
//! is what carries it.
//!
//! [`hpack`]: crate::codecs::hpack
//! [`qpack`]: crate::codecs::qpack
//! [`h2::frames`]: crate::versions::h2::frames

use bytes::{Bytes, BytesMut};

use crate::codecs::qpack;
use crate::versions::common::Error;
use crate::versions::quic::Varint;

/// The error codes a stream reset or connection close carries.
pub struct Code;

impl Code {
    /// The connection or stream ended cleanly.
    pub const NO_ERROR: u64 = 0x0100;
    /// A protocol violation with no better code.
    pub const GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
    /// Something failed on this end.
    pub const INTERNAL_ERROR: u64 = 0x0102;
    /// A stream was opened that should not have been.
    pub const STREAM_CREATION_ERROR: u64 = 0x0103;
    /// A stream the connection depends on was closed.
    pub const CLOSED_CRITICAL_STREAM: u64 = 0x0104;
    /// A frame arrived where it does not belong.
    pub const FRAME_UNEXPECTED: u64 = 0x0105;
    /// A frame is malformed.
    pub const FRAME_ERROR: u64 = 0x0106;
    /// The peer is generating excessive load.
    pub const EXCESSIVE_LOAD: u64 = 0x0107;
    /// An identifier was used outside its permitted range.
    pub const ID_ERROR: u64 = 0x0108;
    /// The settings are invalid.
    pub const SETTINGS_ERROR: u64 = 0x0109;
    /// The control stream carried no SETTINGS first.
    pub const MISSING_SETTINGS: u64 = 0x010a;
    /// The request was declined before any processing.
    pub const REQUEST_REJECTED: u64 = 0x010b;
    /// The request is no longer wanted.
    pub const REQUEST_CANCELLED: u64 = 0x010c;
    /// The stream ended before the message did.
    pub const REQUEST_INCOMPLETE: u64 = 0x010d;
    /// The message is malformed.
    pub const MESSAGE_ERROR: u64 = 0x010e;
    /// A tunnel failed.
    pub const CONNECT_ERROR: u64 = 0x010f;
    /// The peer should retry over an earlier version.
    pub const VERSION_FALLBACK: u64 = 0x0110;

    /// A field section could not be decoded.
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
    /// The encoder stream is unusable.
    pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
    /// The decoder stream is unusable.
    pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;
    /// An HTTP Datagram was malformed (RFC 9297 §2.1).
    pub const DATAGRAM_ERROR: u64 = 0x33;

    /// The code to close a connection with over `error`, when nothing more
    /// specific was recorded for it.
    ///
    /// A ceiling passed is excessive load, a stream's failure carries its own
    /// code, and anything else this end cannot pin on a named violation is a
    /// general protocol error, or an internal one when it was this end that
    /// failed — which includes a caller's mistake ([`Error::Invalid`]).
    pub fn of(error: &Error) -> u64 {
        match error {
            Error::Closed => Self::NO_ERROR,
            Error::Protocol(_) | Error::Version(_) => Self::GENERAL_PROTOCOL_ERROR,
            Error::Limit(_) | Error::Timeout(_) => Self::EXCESSIVE_LOAD,
            Error::Stream { code, .. } => *code,
            Error::Invalid(_) | Error::TLS(_) | Error::IO(_) => Self::INTERNAL_ERROR,
        }
    }
}

/// A frame or setting that breaks RFC 9114, with the error code the
/// connection is to be closed with.
///
/// Every failure the frame layer reports is a connection error, and RFC 9114
/// names a different code for each kind — a malformed payload, a frame
/// reserved by HTTP/2, a bad setting — so the code travels with the failure
/// rather than being guessed at further up. The one exception is
/// `EXCESSIVE_LOAD` from [`FrameReader::next_piece`]: a frame too long to hold is a
/// limit of this end's, not a violation, and the caller decides whether it
/// costs the stream or the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError {
    /// The HTTP/3 error code from [`Code`].
    pub code: u64,
    /// Why the frame was refused.
    pub reason: String,
}

impl FrameError {
    /// A failure closing the connection with `code`.
    pub fn new(code: u64, reason: impl Into<String>) -> Self {
        Self { code, reason: reason.into() }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({:#x})", self.reason, self.code)
    }
}

impl std::error::Error for FrameError {}

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        Error::Protocol(error.reason)
    }
}

/// The kind of an HTTP/3 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// `DATA`: message body octets.
    Data,
    /// `HEADERS`: a QPACK-compressed field section.
    Headers,
    /// `CANCEL_PUSH`: a promised push is no longer wanted.
    CancelPush,
    /// `SETTINGS`: connection parameters, on the control stream.
    Settings,
    /// `PUSH_PROMISE`: a promised stream; refused here, since push is disabled.
    PushPromise,
    /// `GOAWAY`: no further requests will be accepted.
    GoAway,
    /// `MAX_PUSH_ID`: how far push identifiers may go.
    MaxPushID,
    /// `PRIORITY_UPDATE` for a request stream (RFC 9218 §7.2).
    PriorityUpdateRequest,
    /// `PRIORITY_UPDATE` for a push stream (RFC 9218 §7.2).
    PriorityUpdatePush,
}

impl FrameType {
    /// Frame types reserved so that an HTTP/2 frame cannot be mistaken for
    /// one.
    ///
    /// A peer sending these is speaking the wrong protocol, and must be
    /// rejected rather than ignored.
    pub const RESERVED: &[u64] = &[0x02, 0x06, 0x08, 0x09];

    /// The type code that goes on the wire.
    pub fn code(&self) -> u64 {
        match self {
            Self::Data => 0x00,
            Self::Headers => 0x01,
            Self::CancelPush => 0x03,
            Self::Settings => 0x04,
            Self::PushPromise => 0x05,
            Self::GoAway => 0x07,
            Self::MaxPushID => 0x0d,
            Self::PriorityUpdateRequest => 0xf0700,
            Self::PriorityUpdatePush => 0xf0701,
        }
    }

    /// The frame type a code names, or `None` for an unknown type.
    ///
    /// Unknown types are skipped rather than rejected, so extensions and
    /// greasing do not break the connection. [`FrameType::RESERVED`] are
    /// caught before this and rejected.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            0x00 => Some(Self::Data),
            0x01 => Some(Self::Headers),
            0x03 => Some(Self::CancelPush),
            0x04 => Some(Self::Settings),
            0x05 => Some(Self::PushPromise),
            0x07 => Some(Self::GoAway),
            0x0d => Some(Self::MaxPushID),
            0xf0700 => Some(Self::PriorityUpdateRequest),
            0xf0701 => Some(Self::PriorityUpdatePush),
            _ => None,
        }
    }
}

/// One decoded HTTP/3 frame.
///
/// There is no stream identifier here: the stream is whichever one the frame
/// arrived on, since QUIC keeps them apart.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// Message body octets.
    Data(Bytes),
    /// A QPACK-compressed field section.
    Headers(Bytes),
    /// A promised push is no longer wanted.
    CancelPush {
        /// The push being cancelled.
        push_id: u64,
    },
    /// Connection parameters, as identifier and value pairs.
    Settings(Vec<(u64, u64)>),
    /// A promised stream. Refused here, since push is disabled.
    PushPromise {
        /// The push being promised.
        push_id: u64,
        /// The compressed field block of the promised request.
        block: Bytes,
    },
    /// No further requests will be accepted.
    GoAway {
        /// The last request or push that may still be processed.
        id: u64,
    },
    /// How far push identifiers may go.
    MaxPushID {
        /// The new ceiling.
        push_id: u64,
    },
    /// A client's new priority for one response, on its control stream (RFC
    /// 9218 §7.2).
    PriorityUpdate {
        /// Whether `id` is a push identifier rather than a request stream.
        push: bool,
        /// The request stream or push being reprioritised.
        id: u64,
        /// The Priority Field Value, written as the `Priority` header field
        /// is; see [`crate::priority::Priority::parse`].
        value: Bytes,
    },
}

impl Frame {
    /// Takes one whole frame off the front of a buffer.
    ///
    /// [`Frame::take`], for a caller that needs only to know the frame was
    /// refused and not the code to close the connection with.
    ///
    /// # Errors
    ///
    /// As [`Frame::take`], as an [`Error::Protocol`].
    pub fn parse(buffer: &mut BytesMut) -> Result<Option<Frame>, Error> {
        Ok(Self::take(buffer)?)
    }

    /// Takes one whole frame off the front of a buffer.
    ///
    /// `None` when the frame has not fully arrived; the buffer is left untouched
    /// so the call can be repeated as more octets come in. Frames of unknown type
    /// are consumed and skipped over rather than returned.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `FRAME_UNEXPECTED` for a
    /// [`FrameType::RESERVED`] frame, which means the peer is speaking HTTP/2
    /// (RFC 9114 §7.2.8), and otherwise as [`Frame::build`].
    pub fn take(buffer: &mut BytesMut) -> Result<Option<Frame>, FrameError> {
        loop {
            let Some(header) = FrameHeader::parse(buffer) else {
                return Ok(None);
            };

            let kind = header.kind()?;
            let length = header.addressable_length()?;
            let Some(total) = header.size.checked_add(length) else {
                return Err(FrameError::new(Code::FRAME_ERROR, format!("frame length {length} cannot be addressed")));
            };

            if buffer.len() < total {
                return Ok(None);
            }

            let mut frame = buffer.split_to(total).freeze();
            let payload = frame.split_off(header.size);

            if let Some(kind) = kind {
                return Frame::build(kind, &payload, Some(&payload)).map(Some);
            }
        }
    }

    /// The frame's type.
    pub fn kind(&self) -> FrameType {
        match self {
            Self::Data(_) => FrameType::Data,
            Self::Headers(_) => FrameType::Headers,
            Self::CancelPush { .. } => FrameType::CancelPush,
            Self::Settings(_) => FrameType::Settings,
            Self::PushPromise { .. } => FrameType::PushPromise,
            Self::GoAway { .. } => FrameType::GoAway,
            Self::MaxPushID { .. } => FrameType::MaxPushID,
            Self::PriorityUpdate { push: false, .. } => FrameType::PriorityUpdateRequest,
            Self::PriorityUpdate { push: true, .. } => FrameType::PriorityUpdatePush,
        }
    }

    /// Appends the payload, without the type and length that precede it.
    pub fn write_payload(&self, out: &mut BytesMut) {
        match self {
            Self::Data(data) | Self::Headers(data) => out.extend_from_slice(data),

            Self::CancelPush { push_id } | Self::MaxPushID { push_id } => Varint::encode(out, *push_id),

            Self::GoAway { id } => Varint::encode(out, *id),

            Self::Settings(params) => {
                for (id, value) in params {
                    Varint::encode(out, *id);
                    Varint::encode(out, *value);
                }
            }

            Self::PushPromise { push_id, block } => {
                Varint::encode(out, *push_id);
                out.extend_from_slice(block);
            }

            Self::PriorityUpdate { id, value, .. } => {
                Varint::encode(out, *id);
                out.extend_from_slice(value);
            }
        }
    }

    /// How long the payload will be, worked out without writing it.
    ///
    /// The length precedes the payload on the wire, so it has to be known
    /// first.
    pub fn payload_len(&self) -> usize {
        match self {
            Self::Data(data) | Self::Headers(data) => data.len(),

            Self::CancelPush { push_id } | Self::MaxPushID { push_id } => Varint::len(*push_id),

            Self::GoAway { id } => Varint::len(*id),

            Self::Settings(params) => {
                params.iter().map(|(id, value)| Varint::len(*id) + Varint::len(*value)).sum()
            }

            Self::PushPromise { push_id, block } => Varint::len(*push_id) + block.len(),

            Self::PriorityUpdate { id, value, .. } => Varint::len(*id) + value.len(),
        }
    }

    /// The payload on its own.
    pub fn payload(&self) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(self.payload_len());
        self.write_payload(&mut out);
        out.into()
    }

    /// Appends the whole frame: type, length, payload.
    ///
    /// # Panics
    ///
    /// Debug builds assert that [`Frame::payload_len`] agreed with what
    /// [`Frame::write_payload`] actually wrote; if they disagreed the length
    /// on the wire would be wrong and the stream unreadable.
    pub fn encode_into(&self, out: &mut BytesMut) {
        let length = self.payload_len();

        out.reserve(length + 2 * Varint::len(Varint::MAXIMUM));
        Varint::encode(out, self.kind().code());
        Varint::encode(out, length as u64);

        let start = out.len();
        self.write_payload(out);
        debug_assert_eq!(out.len() - start, length, "payload_len disagreed with write_payload");
    }

    /// Appends a frame of `kind` carrying `payload`.
    ///
    /// [`Frame::encode_into`] needs a [`Frame`], and a frame owns its payload;
    /// this is for a caller framing octets it means to keep, such as a field
    /// block encoded into a buffer it reuses between messages.
    pub fn write(kind: FrameType, payload: &[u8], out: &mut BytesMut) {
        out.reserve(payload.len() + 2 * Varint::len(Varint::MAXIMUM));
        Self::write_header(kind, payload.len(), out);
        out.extend_from_slice(payload);
    }

    /// Appends the type and length of a frame of `kind` whose `length`
    /// payload octets follow by another way.
    pub fn write_header(kind: FrameType, length: usize, out: &mut BytesMut) {
        Varint::encode(out, kind.code());
        Varint::encode(out, length as u64);
    }

    /// The whole frame as its own buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(self.payload_len() + 2 * Varint::len(Varint::MAXIMUM));
        self.encode_into(&mut out);
        out.into()
    }

    /// Decodes a frame payload, copying it.
    ///
    /// # Errors
    ///
    /// As [`Frame::assemble`].
    pub fn decode(kind: FrameType, payload: &[u8]) -> Result<Self, Error> {
        Self::assemble(kind, payload, None)
    }

    /// [`Frame::decode`] over a shared buffer, so a body is referenced rather
    /// than copied.
    ///
    /// # Errors
    ///
    /// As [`Frame::assemble`].
    pub fn decode_shared(kind: FrameType, payload: &Bytes) -> Result<Self, Error> {
        Self::assemble(kind, payload.as_ref(), Some(payload))
    }

    /// Decodes a frame payload, referencing `shared` where one is given.
    ///
    /// [`Frame::build`], for a caller that needs only to know the payload was
    /// refused and not the code to close the connection with.
    ///
    /// # Errors
    ///
    /// As [`Frame::build`], as an [`Error::Protocol`].
    pub fn assemble(kind: FrameType, payload: &[u8], shared: Option<&Bytes>) -> Result<Self, Error> {
        Ok(Self::build(kind, payload, shared)?)
    }

    /// Decodes a frame payload, referencing `shared` where one is given.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `FRAME_ERROR` when a payload that must be
    /// a single variable-length integer is not, when SETTINGS ends inside a
    /// parameter, when PUSH_PROMISE carries no push identifier (RFC 9114
    /// §7.1), or when PRIORITY_UPDATE carries no prioritized element (RFC
    /// 9218 §7.2), and one of `SETTINGS_ERROR` when SETTINGS repeats a parameter
    /// (§7.2.4).
    pub fn build(kind: FrameType, payload: &[u8], shared: Option<&Bytes>) -> Result<Self, FrameError> {
        let borrow = |slice: &[u8]| match shared {
            Some(whole) => whole.slice_ref(slice),
            None => Bytes::copy_from_slice(slice),
        };

        let only = |name: &str| Varint::only(payload, name).map_err(|error| FrameError::new(Code::FRAME_ERROR, error.to_string()));

        match kind {
            FrameType::Data => Ok(Self::Data(borrow(payload))),
            FrameType::Headers => Ok(Self::Headers(borrow(payload))),

            FrameType::CancelPush => Ok(Self::CancelPush { push_id: only("CANCEL_PUSH")? }),
            FrameType::MaxPushID => Ok(Self::MaxPushID { push_id: only("MAX_PUSH_ID")? }),
            FrameType::GoAway => Ok(Self::GoAway { id: only("GOAWAY")? }),

            FrameType::Settings => {
                let mut rest = payload;
                let mut params = Vec::new();

                while !rest.is_empty() {
                    let (consumed, id) = Varint::decode(rest);
                    let (taken, value) = Varint::decode(&rest[consumed..]);

                    if consumed == 0 || taken == 0 {
                        return Err(FrameError::new(Code::FRAME_ERROR, "SETTINGS ends inside a parameter"));
                    }

                    params.push((id, value));
                    rest = &rest[consumed + taken..];
                }

                // Sorted rather than compared pairwise: a frame can carry
                // thousands of parameters, and a pairwise search would cost
                // the square of that.
                let mut ids: Vec<u64> = params.iter().map(|(id, _)| *id).collect();
                ids.sort_unstable();

                if let Some(pair) = ids.windows(2).find(|pair| pair[0] == pair[1]) {
                    return Err(FrameError::new(Code::SETTINGS_ERROR, format!("setting {:#x} is repeated", pair[0])));
                }

                Ok(Self::Settings(params))
            }

            FrameType::PushPromise => {
                let (consumed, push_id) = Varint::decode(payload);
                if consumed == 0 {
                    return Err(FrameError::new(Code::FRAME_ERROR, "PUSH_PROMISE has no push identifier"));
                }

                Ok(Self::PushPromise { push_id, block: borrow(&payload[consumed..]) })
            }

            FrameType::PriorityUpdateRequest | FrameType::PriorityUpdatePush => {
                let (consumed, id) = Varint::decode(payload);
                if consumed == 0 {
                    return Err(FrameError::new(Code::FRAME_ERROR, "PRIORITY_UPDATE has no prioritized element"));
                }

                Ok(Self::PriorityUpdate { push: kind == FrameType::PriorityUpdatePush, id, value: borrow(&payload[consumed..]) })
            }
        }
    }
}

/// The type and length that open every frame (RFC 9114 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// The frame's type code, which may name a type this library does not know.
    pub code: u64,
    /// How many payload octets follow the header.
    pub length: u64,
    /// How many octets the type and length take on the wire.
    pub size: usize,
}

impl FrameHeader {
    /// Reads the type and length off the front of `data`.
    ///
    /// `None` when they have not both arrived yet.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (taken, code) = Varint::decode(data);
        if taken == 0 {
            return None;
        }

        let (took, length) = Varint::decode(&data[taken..]);
        if took == 0 {
            return None;
        }

        Some(Self { code, length, size: taken + took })
    }

    /// The frame type the header names, or `None` for a type this library
    /// does not know, whose frame is to be skipped (RFC 9114 §9).
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `FRAME_UNEXPECTED` for a
    /// [`FrameType::RESERVED`] type, which means the peer is speaking HTTP/2
    /// (RFC 9114 §7.2.8).
    pub fn kind(&self) -> Result<Option<FrameType>, FrameError> {
        if FrameType::RESERVED.contains(&self.code) {
            return Err(FrameError::new(Code::FRAME_UNEXPECTED, format!("frame type {:#x} is reserved", self.code)));
        }

        Ok(FrameType::from_code(self.code))
    }

    /// [`FrameHeader::length`] as a `usize`, for a payload that is to be held
    /// in memory.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `FRAME_ERROR` when the length does not fit
    /// in a `usize`, as a varint length past 2^32 does on a 32-bit target; it
    /// is refused rather than truncated into a shorter, wrong frame.
    pub fn addressable_length(&self) -> Result<usize, FrameError> {
        usize::try_from(self.length).map_err(|_| FrameError::new(Code::FRAME_ERROR, format!("frame length {} cannot be addressed", self.length)))
    }
}

/// What a [`FrameReader`] hands on.
#[derive(Debug, PartialEq, Eq)]
pub enum FramePiece {
    /// A whole frame of a known type other than DATA.
    Frame(Frame),
    /// The next octets of a DATA frame's payload, as they arrived.
    ///
    /// Every DATA frame yields one piece as soon as its header has been
    /// read, holding whatever of the payload came with it, which may be
    /// nothing; each later piece holds at least one octet.
    Data(Bytes),
    /// A frame of a type this library does not know has begun. Its payload
    /// is discarded as it arrives (RFC 9114 §9); the code is given so a
    /// caller can tell such a frame from the one it expected, as the control
    /// stream must (§6.2.1).
    Unknown(u64),
}

/// Where a [`FrameReader`] stands in the stream it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Between frames, waiting for the next header.
    Header,
    /// Inside a DATA frame, with this many payload octets still to come.
    Data(u64),
    /// Inside a frame of unknown type, with this many octets still to discard.
    Skip(u64),
    /// Gathering the payload of a frame of this kind and length.
    Whole(FrameType, usize),
}

/// Reads frames off one stream as its octets arrive.
///
/// [`Frame::take`] needs a frame to have arrived whole before it parses it.
/// That is the right shape for a buffer known to hold whole frames, and the
/// wrong one for a stream: a DATA frame may be as long as the body, and an
/// unknown frame as long as the peer likes. So this reader holds only what it
/// must:
///
/// - a frame header, until both of its varints are in;
/// - the payload of a known frame other than DATA, which is only useful
///   whole, up to the `max_frame_size` it was made with;
///
/// and hands DATA payload on as it arrives ([`FramePiece::Data`]) and
/// discards an unknown frame's payload as it arrives
/// ([`FramePiece::Unknown`]). What it holds is therefore bounded by
/// `max_frame_size`, a header, and the octets of the last
/// [`FrameReader::feed`].
#[derive(Debug)]
pub struct FrameReader {
    buffer: BytesMut,
    reading: Reading,
    max_frame_size: u64,
}

impl FrameReader {
    /// A reader at the start of a stream, holding whole frames of at most
    /// `max_frame_size` payload octets.
    pub fn new(max_frame_size: u64) -> Self {
        Self { buffer: BytesMut::new(), reading: Reading::Header, max_frame_size }
    }

    /// Takes in octets that arrived on the stream.
    ///
    /// They are only held: [`FrameReader::next_piece`] parses them.
    pub fn feed(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Takes in octets that `fill` appends to the reader's own buffer, and
    /// returns what `fill` returns.
    ///
    /// This is [`FrameReader::feed`] for a source that can write into a
    /// buffer it is handed — a QUIC stream read with
    /// [`QUICTransport::receive_into`] — which saves the copy out of a
    /// scratch buffer. `fill` must only append: what it finds in the buffer
    /// has arrived already and is not yet parsed.
    ///
    /// [`QUICTransport::receive_into`]: crate::versions::quic::QUICTransport::receive_into
    pub fn feed_with<T>(&mut self, fill: impl FnOnce(&mut BytesMut) -> T) -> T {
        fill(&mut self.buffer)
    }

    /// How many octets are held and not yet handed on.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Whether the reader stands between frames with nothing held, which is
    /// the only place a stream may end (RFC 9114 §7.1).
    pub fn at_boundary(&self) -> bool {
        self.reading == Reading::Header && self.buffer.is_empty()
    }

    /// Takes the next piece out of what has arrived.
    ///
    /// `None` when nothing more can be handed on until more octets arrive.
    /// Called until it returns `None` after every [`FrameReader::feed`],
    /// this keeps the reader within the bound the type describes.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `EXCESSIVE_LOAD` for a frame that would
    /// have to be held whole and is longer than `max_frame_size` — refused
    /// from its header, before any of it is held; whether that ends the
    /// stream or the connection is the caller's to decide — and otherwise as
    /// [`FrameHeader::kind`], [`FrameHeader::addressable_length`] and
    /// [`Frame::build`]. After an error the reader is of no further use.
    pub fn next_piece(&mut self) -> Result<Option<FramePiece>, FrameError> {
        loop {
            match self.reading {
                Reading::Header => {
                    let Some(header) = FrameHeader::parse(&self.buffer) else {
                        return Ok(None);
                    };

                    let kind = header.kind()?;
                    let _ = self.buffer.split_to(header.size);

                    match kind {
                        None => {
                            self.reading = Reading::Skip(header.length);
                            return Ok(Some(FramePiece::Unknown(header.code)));
                        }
                        Some(FrameType::Data) => {
                            return Ok(Some(FramePiece::Data(self.take_data(header.length))));
                        }
                        Some(kind) => {
                            if header.length > self.max_frame_size {
                                let reason = format!("a {kind:?} frame of {} octets exceeds {}", header.length, self.max_frame_size);
                                return Err(FrameError::new(Code::EXCESSIVE_LOAD, reason));
                            }
                            self.reading = Reading::Whole(kind, header.addressable_length()?);
                        }
                    }
                }

                Reading::Data(remaining) => {
                    if remaining == 0 {
                        self.reading = Reading::Header;
                        continue;
                    }
                    if self.buffer.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(FramePiece::Data(self.take_data(remaining))));
                }

                Reading::Skip(remaining) => {
                    let discard = Self::available(remaining, self.buffer.len());
                    let _ = self.buffer.split_to(discard);

                    let remaining = remaining - discard as u64;
                    if remaining > 0 {
                        self.reading = Reading::Skip(remaining);
                        return Ok(None);
                    }
                    self.reading = Reading::Header;
                }

                Reading::Whole(kind, length) => {
                    if self.buffer.len() < length {
                        return Ok(None);
                    }

                    let payload = self.buffer.split_to(length).freeze();
                    self.reading = Reading::Header;
                    return Frame::build(kind, &payload, Some(&payload)).map(|frame| Some(FramePiece::Frame(frame)));
                }
            }
        }
    }

    /// Takes as much of a DATA payload with `remaining` octets to come as has
    /// arrived, and notes what is left.
    fn take_data(&mut self, remaining: u64) -> Bytes {
        let taken = Self::available(remaining, self.buffer.len());
        let left = remaining - taken as u64;

        self.reading = match left {
            0 => Reading::Header,
            left => Reading::Data(left),
        };

        self.buffer.split_to(taken).freeze()
    }

    /// The smaller of `wanted` and `held`, as a `usize`.
    fn available(wanted: u64, held: usize) -> usize {
        usize::try_from(wanted).map_or(held, |wanted| wanted.min(held))
    }
}

/// What a stream is for.
///
/// A unidirectional stream announces its kind with a code at the front; a
/// bidirectional one carries a request and has no such prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// The control stream, carrying SETTINGS and connection-wide frames.
    Control,
    /// A push stream. Not opened here, since push is disabled.
    Push,
    /// The QPACK encoder stream, carrying table insertions.
    QPACKEncoder,
    /// The QPACK decoder stream, carrying acknowledgements.
    QPACKDecoder,
    /// A bidirectional request stream.
    Request,
}

impl StreamKind {
    /// The code a unidirectional stream announces itself with, or `None` for
    /// [`StreamKind::Request`], which is bidirectional and announces nothing.
    pub fn code(&self) -> Option<u64> {
        match self {
            Self::Control => Some(0x00),
            Self::Push => Some(0x01),
            Self::QPACKEncoder => Some(0x02),
            Self::QPACKDecoder => Some(0x03),
            Self::Request => None,
        }
    }

    /// Whether the connection depends on the stream for its whole life.
    ///
    /// Each end opens exactly one control stream and one of each QPACK
    /// stream; a second, or one that ends, is a connection error (RFC 9114
    /// §6.2.1, RFC 9204 §4.2).
    pub fn critical(&self) -> bool {
        matches!(self, Self::Control | Self::QPACKEncoder | Self::QPACKDecoder)
    }

    /// The stream kind a code names, or `None` for an unknown one.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            0x00 => Some(Self::Control),
            0x01 => Some(Self::Push),
            0x02 => Some(Self::QPACKEncoder),
            0x03 => Some(Self::QPACKDecoder),
            _ => None,
        }
    }
}

/// The parameters one end of a connection has announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The QPACK dynamic table capacity this end is willing to hold.
    pub qpack_max_table_capacity: u64,
    /// How many streams may be QPACK-blocked at once.
    pub qpack_blocked_streams: u64,
    /// The largest decoded field section; `None` leaves it unbounded.
    pub max_field_section_size: Option<u64>,
    /// Whether extended CONNECT, and so WebSocket, is allowed.
    pub enable_connect_protocol: bool,
    /// Whether HTTP Datagrams may be sent (RFC 9297 §2.1.1).
    pub h3_datagram: bool,
}

impl Settings {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY`: the QPACK dynamic table ceiling.
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`: the largest decoded field section.
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    /// `SETTINGS_QPACK_BLOCKED_STREAMS`: how many streams may be blocked at once.
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`: whether extended CONNECT is allowed.
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    /// `SETTINGS_H3_DATAGRAM`: whether HTTP Datagrams may be sent (RFC 9297
    /// §2.1.1).
    pub const H3_DATAGRAM: u64 = 0x33;

    /// Settings reserved so that an HTTP/2 setting cannot be mistaken for
    /// one, from HTTP/2's identifiers.
    pub const RESERVED: &[u64] = &[0x00, 0x02, 0x03, 0x04, 0x05];

    /// The `n`th setting identifier reserved for greasing, `0x1f * n + 0x21`
    /// (RFC 9114 §7.2.4.1): one with no meaning, which an endpoint SHOULD
    /// send so that its peer keeps ignoring identifiers it does not know.
    ///
    /// `n` is a `u32` so that every identifier fits a QUIC integer.
    pub fn grease(n: u32) -> u64 {
        0x1f * u64::from(n) + 0x21
    }

    /// Whether `id` is one of the identifiers [`Settings::grease`] names,
    /// which MUST NOT be given any meaning on receipt (RFC 9114 §7.2.4.1).
    pub fn is_grease(id: u64) -> bool {
        id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
    }

    /// The parameters as they go on the wire.
    pub fn parameters(&self) -> Vec<(u64, u64)> {
        let mut params = vec![
            (Settings::QPACK_MAX_TABLE_CAPACITY, self.qpack_max_table_capacity),
            (Settings::QPACK_BLOCKED_STREAMS, self.qpack_blocked_streams),
            (Settings::ENABLE_CONNECT_PROTOCOL, u64::from(self.enable_connect_protocol)),
            (Settings::H3_DATAGRAM, u64::from(self.h3_datagram)),
        ];

        if let Some(size) = self.max_field_section_size {
            params.push((Settings::MAX_FIELD_SECTION_SIZE, size));
        }

        params
    }

    /// What a peer must be assumed to have advertised before its SETTINGS
    /// arrives.
    ///
    /// Conservative throughout: no dynamic table, no blocked streams, no
    /// extended CONNECT — nothing that could be got wrong by assuming it.
    /// This is the base a peer's parameters are applied onto, not
    /// [`Settings::default`], which is what this end advertises.
    pub fn peer() -> Self {
        Self {
            qpack_max_table_capacity: qpack::DynamicTable::DEFAULT_CAPACITY as u64,
            qpack_blocked_streams: 0,
            max_field_section_size: None,
            enable_connect_protocol: false,
            h3_datagram: false,
        }
    }

    /// Applies one parameter.
    ///
    /// Unknown identifiers are ignored, so extensions and greasing do not
    /// break the connection.
    ///
    /// # Errors
    ///
    /// As [`Settings::set`], as an [`Error::Protocol`].
    pub fn apply(&mut self, id: u64, value: u64) -> Result<(), Error> {
        Ok(self.set(id, value)?)
    }

    /// Applies one parameter, as [`Settings::apply`] does.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] of `SETTINGS_ERROR` for a
    /// [`Settings::RESERVED`] identifier, which means the peer is speaking
    /// HTTP/2 (RFC 9114 §7.2.4.1), and for a flag that is neither zero nor
    /// one.
    pub fn set(&mut self, id: u64, value: u64) -> Result<(), FrameError> {
        if Settings::RESERVED.contains(&id) {
            return Err(FrameError::new(Code::SETTINGS_ERROR, format!("setting {id:#x} is reserved")));
        }

        match id {
            Settings::QPACK_MAX_TABLE_CAPACITY => self.qpack_max_table_capacity = value,
            Settings::QPACK_BLOCKED_STREAMS => self.qpack_blocked_streams = value,
            Settings::MAX_FIELD_SECTION_SIZE => self.max_field_section_size = Some(value),

            Settings::ENABLE_CONNECT_PROTOCOL => {
                if value > 1 {
                    return Err(FrameError::new(Code::SETTINGS_ERROR, "SETTINGS_ENABLE_CONNECT_PROTOCOL is not a flag"));
                }
                self.enable_connect_protocol = value == 1;
            }

            Settings::H3_DATAGRAM => {
                // RFC 9297 §2.1.1: anything but 0 or 1 is H3_SETTINGS_ERROR.
                if value > 1 {
                    return Err(FrameError::new(Code::SETTINGS_ERROR, "SETTINGS_H3_DATAGRAM is not a flag"));
                }
                self.h3_datagram = value == 1;
            }

            _ => {}
        }

        Ok(())
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            qpack_max_table_capacity: qpack::Decoder::DEFAULT_MAX_CAPACITY as u64,
            qpack_blocked_streams: qpack::Decoder::DEFAULT_MAX_BLOCKED_STREAMS as u64,
            max_field_section_size: None,
            enable_connect_protocol: true,
            h3_datagram: true,
        }
    }
}

