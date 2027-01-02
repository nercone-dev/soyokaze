//! The WebSocket protocol, over all three versions of HTTP.
//!
//! The handshake differs by version and the framing does not. Over HTTP/1.1 it
//! is an `Upgrade`; over HTTP/2 and HTTP/3 it is an extended `CONNECT` naming
//! `websocket` in `:protocol`. [`AnyConnection::accept_websocket`] and
//! [`AnyConnection::open_websocket`] do whichever applies, and both hand back
//! the same [`WebSocketConnection`].
//!
//! What the connection runs over differs too: HTTP/1.1 gives up its transport
//! outright, while HTTP/2 and HTTP/3 tunnel one stream and leave the rest of
//! the connection running.
//!
//! Framing is enforced in both directions: clients must mask and servers must
//! not, control frames must be short and unfragmented, text must be valid
//! UTF-8, and close codes must be ones that may appear on the wire.
//!
//! A connection is full duplex once [`WebSocketConnection::split`] parts it
//! into a [`WebSocketReader`] and a [`WebSocketWriter`]: one task waits for
//! messages while others send. The reader answers pings and echoes a close
//! through a writer of its own, and every writer of one connection goes
//! through the same lock, so frames are never interleaved.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::codecs::base64::Base64;
use crate::helpers::scan::Scan;
use crate::helpers::sha1::SHA1;
use crate::helpers::sync::{Lock, Timeout};
use crate::types::{ConnectionID, Headers, Limits, Message, Method, Role, Version};
use crate::versions::common::{Buffer, Error, Linger};
use crate::versions::connection::{AnyConnection, Connection, Transport};

pub mod deflate;
pub mod extension;

use deflate::{Deflate, DeflateConfig, MessageDeflater, MessageInflater};

/// The fixed string a server hashes with the client's nonce to prove it read
/// the handshake.
pub const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The protocol version this implements, as `Sec-WebSocket-Version` carries it.
pub const VERSION: &str = "13";

/// The protocol name, in `Upgrade` and in `:protocol`.
pub const PROTOCOL: &str = "websocket";

/// The largest payload a control frame may carry.
pub const MAXIMUM_CONTROL_PAYLOAD: usize = 125;

/// What a frame is.
///
/// Control opcodes have the high bit of their code set, which is what
/// [`Opcode::control`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// More of the message the previous frame began.
    Continuation,
    /// A message that must be valid UTF-8.
    Text,
    /// A message of arbitrary octets.
    Binary,
    /// Begin the closing handshake.
    Close,
    /// A liveness probe, to be answered with [`Opcode::Pong`].
    Ping,
    /// An answer to a [`Opcode::Ping`], or an unsolicited keepalive.
    Pong,
}

impl Opcode {
    /// The opcode as it appears in a frame header.
    pub fn code(&self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xa,
        }
    }

    /// The opcode a code names, or `None` when it is reserved.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xa => Some(Self::Pong),
            _ => None,
        }
    }

    /// Whether this is a control frame, which may interleave with a message
    /// but must be short and unfragmented.
    pub fn control(&self) -> bool {
        self.code() & 0x8 != 0
    }
}

/// Why a connection is being closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseCode {
    /// 1000: the exchange finished.
    Normal,
    /// 1001: this end is going away.
    GoingAway,
    /// 1002: the peer broke the protocol.
    ProtocolError,
    /// 1003: the peer sent data of a kind this end cannot accept.
    UnsupportedData,
    /// 1007: a message did not match its type, such as text that is not UTF-8.
    InvalidPayload,
    /// 1008: a message broke a policy this end enforces.
    PolicyViolation,
    /// 1009: a message was too large to process.
    MessageTooBig,
    /// 1010: the server did not agree to a required extension.
    MandatoryExtension,
    /// 1011: something failed on this end.
    InternalError,
}

impl CloseCode {
    /// The numeric code as it appears in a close payload.
    pub fn code(&self) -> u16 {
        match self {
            Self::Normal => 1000,
            Self::GoingAway => 1001,
            Self::ProtocolError => 1002,
            Self::UnsupportedData => 1003,
            Self::InvalidPayload => 1007,
            Self::PolicyViolation => 1008,
            Self::MessageTooBig => 1009,
            Self::MandatoryExtension => 1010,
            Self::InternalError => 1011,
        }
    }

    /// The close code a number names, or `None` when it is not one of these.
    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            1000 => Some(Self::Normal),
            1001 => Some(Self::GoingAway),
            1002 => Some(Self::ProtocolError),
            1003 => Some(Self::UnsupportedData),
            1007 => Some(Self::InvalidPayload),
            1008 => Some(Self::PolicyViolation),
            1009 => Some(Self::MessageTooBig),
            1010 => Some(Self::MandatoryExtension),
            1011 => Some(Self::InternalError),
            _ => None,
        }
    }

    /// Whether a close code may appear on the wire.
    ///
    /// The defined codes, the IANA-registered 1012–1014 (Service Restart,
    /// Try Again Later, Bad Gateway — which proxies and servers send on a
    /// normal restart), plus 3000–4999, which are left to applications and
    /// registered use. Codes such as 1005 and 1006 stand for "no code was
    /// sent" and must never be sent as one.
    pub fn permitted(code: u16) -> bool {
        Self::from_code(code).is_some() || (1012..=1014).contains(&code) || (3000..5000).contains(&code)
    }
}

/// Where a frame's payload sits within the octets that carry it.
///
/// [`FrameHead::decode`] reads everything but the payload, so a caller that
/// holds the octets in a buffer can split the payload off in place rather
/// than copy it out — which is what [`Frame::take`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHead {
    /// Whether the frame ends its message.
    pub fin: bool,
    /// The reserved bits `RSV1` to `RSV3`, as they sit in the first octet
    /// (masked by [`FrameHead::RESERVED`]); only those a negotiated extension
    /// defines are ever set.
    pub reserved: u8,
    /// What the frame is.
    pub opcode: Opcode,
    /// The masking key, if the payload is masked.
    pub mask: Option<[u8; 4]>,
    /// Where the payload starts.
    pub start: usize,
    /// How long the payload is.
    pub length: usize,
}

impl FrameHead {
    /// The three reserved bits of a frame's first octet (RFC 6455 §5.2),
    /// which only a negotiated extension may give a meaning.
    pub const RESERVED: u8 = 0x70;

    /// The payload length a frame declares, once the octets that carry it
    /// have arrived, and before the payload has.
    ///
    /// This lets a receiver refuse a frame that is too large on the strength
    /// of its header, rather than buffer it up to the limit first.
    pub fn declared_length(data: &[u8]) -> Option<u64> {
        Self::length_field(data).map(|(_, length)| length)
    }

    /// The payload length field (RFC 6455 §5.2): the seven bits of the second
    /// octet, or the 16 or 64 bits after it that those bits point to. Returns
    /// where the field ends and the length it gives, or `None` until all of
    /// it has arrived.
    pub fn length_field(data: &[u8]) -> Option<(usize, u64)> {
        match data.get(1)? & 0x7f {
            126 => Frame::octets::<2>(data, 2).map(|octets| (4, u64::from(u16::from_be_bytes(octets)))),
            127 => Frame::octets::<8>(data, 2).map(|octets| (10, u64::from_be_bytes(octets))),
            length => Some((2, u64::from(length))),
        }
    }

    /// Reads a frame's header, leaving the payload where it is.
    ///
    /// `None` when the header — or, judged by the length it declares, the
    /// payload — has not fully arrived yet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a reserved bit is set with no
    /// extension negotiated, when the opcode is reserved, when the length has
    /// its high bit set, or when a control frame is longer than
    /// [`MAXIMUM_CONTROL_PAYLOAD`] or fragmented, and [`Error::Limit`] for a
    /// length this platform cannot address.
    pub fn decode(data: &[u8]) -> Result<Option<Self>, Error> {
        Self::decode_with(data, 0)
    }

    /// [`FrameHead::decode`], with the reserved bits in `extensions` — those
    /// the negotiated extensions define, as [`FrameHead::RESERVED`] places
    /// them — allowed to be set.
    ///
    /// # Errors
    ///
    /// As [`FrameHead::decode`], for a reserved bit outside `extensions`.
    pub fn decode_with(data: &[u8], extensions: u8) -> Result<Option<Self>, Error> {
        let Some(head) = Self::peek_with(data, extensions)? else {
            return Ok(None);
        };

        if head.start.checked_add(head.length).filter(|end| *end <= data.len()).is_none() {
            return Ok(None);
        }

        Ok(Some(head))
    }

    /// Reads a frame's header once the header itself has arrived, whether
    /// or not its payload has.
    ///
    /// What lets a receiver look at a payload as it streams in — to check
    /// that text is UTF-8 octet by octet, say — before the frame is whole.
    /// `None` when the header has not fully arrived yet.
    ///
    /// # Errors
    ///
    /// As [`FrameHead::decode`].
    pub fn peek(data: &[u8]) -> Result<Option<Self>, Error> {
        Self::peek_with(data, 0)
    }

    /// [`FrameHead::peek`], with the reserved bits in `extensions` allowed,
    /// as [`FrameHead::decode_with`].
    ///
    /// # Errors
    ///
    /// As [`FrameHead::decode_with`].
    pub fn peek_with(data: &[u8], extensions: u8) -> Result<Option<Self>, Error> {
        if data.len() < 2 {
            return Ok(None);
        }

        let reserved = data[0] & Self::RESERVED;
        if reserved & !extensions != 0 {
            return Err(Error::Protocol("a reserved bit is set that no negotiated extension defines".into()));
        }

        let fin = data[0] & 0x80 != 0;
        let opcode = Opcode::from_code(data[0] & 0x0f).ok_or_else(|| Error::Protocol(format!("opcode {:#x} is reserved", data[0] & 0x0f)))?;

        let masked = data[1] & 0x80 != 0;
        let Some((mut start, length)) = Self::length_field(data) else {
            return Ok(None);
        };

        // RFC 6455 §5.2: "the most significant bit MUST be 0".
        if length & 0x8000_0000_0000_0000 != 0 {
            return Err(Error::Protocol("the payload length has its high bit set".into()));
        }

        if opcode.control() {
            if length > MAXIMUM_CONTROL_PAYLOAD as u64 {
                return Err(Error::Protocol(format!("control frame carries {length} octets")));
            }
            if !fin {
                return Err(Error::Protocol("control frame is fragmented".into()));
            }
        }

        let mask = if masked {
            let Some(mask) = Frame::octets::<4>(data, start) else {
                return Ok(None);
            };

            start += 4;
            Some(mask)
        } else {
            None
        };

        let Ok(length) = usize::try_from(length) else {
            return Err(Error::Limit(format!("a payload of {length} octets cannot be held here")));
        };

        Ok(Some(Self { fin, reserved, opcode, mask, start, length }))
    }
}

/// One WebSocket frame.
///
/// The payload is always unmasked here; masking is applied on the way out and
/// undone on the way in, so nothing above the framing layer sees it.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    /// Whether this frame ends its message.
    pub fin: bool,
    /// The reserved bits, as [`FrameHead::reserved`]: zero unless a
    /// negotiated extension sets them.
    pub reserved: u8,
    /// What the frame is.
    pub opcode: Opcode,
    /// The masking key, which a client must set and a server must not.
    pub mask: Option<[u8; 4]>,
    /// The payload, unmasked.
    pub payload: Bytes,
}

impl Frame {
    /// Fills `out` with cryptographically secure random octets.
    ///
    /// Masking keys and handshake nonces both come from here, so the one
    /// place that needs a source of randomness is this module.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when no source of randomness can be reached;
    /// see [`Random::fill`](crate::helpers::random::Random::fill).
    pub fn random(out: &mut [u8]) -> Result<(), Error> {
        crate::helpers::random::Random::fill(out).map_err(Error::IO)
    }

    /// A complete, unmasked frame.
    ///
    /// The mask is filled in by [`FrameSink::send`] according to the role, so
    /// it need not be set here.
    pub fn new(opcode: Opcode, payload: impl Into<Bytes>) -> Self {
        Self { fin: true, reserved: 0, opcode, mask: None, payload: payload.into() }
    }

    /// The payload of a close frame: the code, then as much of the reason as
    /// fits, per [`Frame::close_reason`].
    pub fn close_payload(code: CloseCode, reason: &str) -> Bytes {
        let reason = Self::close_reason(reason);

        let mut payload = BytesMut::with_capacity(size_of::<u16>() + reason.len());
        payload.extend_from_slice(&code.code().to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        payload.freeze()
    }

    /// As much of a close reason as fits alongside its code.
    ///
    /// A close frame is a control frame, so the whole payload is held to
    /// [`MAXIMUM_CONTROL_PAYLOAD`] and the code takes the first two octets of
    /// it. The cut is made on a character boundary: RFC 6455 §5.5.1 requires
    /// the reason to be valid UTF-8, and half a character is not.
    pub fn close_reason(reason: &str) -> &str {
        let room = MAXIMUM_CONTROL_PAYLOAD - size_of::<u16>();

        let mut end = reason.len().min(room);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }

        &reason[..end]
    }

    /// Checks a close frame's payload.
    ///
    /// An empty payload is allowed and means no code was given.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the payload is a single octet, carries
    /// a code that may not appear on the wire, or has a reason that is not
    /// valid UTF-8, together with the code to fail the connection with
    /// (RFC 6455 §7.4.1): [`CloseCode::InvalidPayload`] for the reason that is
    /// not UTF-8 (§8.1), [`CloseCode::ProtocolError`] for the rest.
    pub fn verify_close(payload: &[u8]) -> Result<(), (CloseCode, Error)> {
        let fault = |message: String| (CloseCode::ProtocolError, Error::Protocol(message));

        let (code, reason) = match payload {
            [] => return Ok(()),
            [high, low, reason @ ..] => (u16::from_be_bytes([*high, *low]), reason),
            [_] => return Err(fault("a close payload cannot be a single octet".into())),
        };

        if !CloseCode::permitted(code) {
            return Err(fault(format!("close code {code} must not appear on the wire")));
        }

        if std::str::from_utf8(reason).is_err() {
            return Err((CloseCode::InvalidPayload, Error::Protocol("the close reason is not valid UTF-8".into())));
        }

        Ok(())
    }

    /// Checks a frame this end is about to send against what RFC 6455 lets
    /// an endpoint put on the wire, as receiving checks the peer's.
    ///
    /// A control frame must be unfragmented and carry at most
    /// [`MAXIMUM_CONTROL_PAYLOAD`] octets (§5.5), a close frame's payload
    /// must pass [`Frame::verify_close`] (§5.5.1, §7.4), and a whole text
    /// message in one frame must be UTF-8 (§5.6). Text spread over several
    /// frames is the sender's to keep valid: one frame of it alone may end
    /// part-way through a code point.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a frame that breaks any of these.
    pub fn verify_outgoing(&self) -> Result<(), Error> {
        if self.opcode.control() {
            if !self.fin {
                return Err(Error::Protocol("a control frame cannot be fragmented".into()));
            }

            if self.payload.len() > MAXIMUM_CONTROL_PAYLOAD {
                return Err(Error::Protocol(format!("a control frame carries at most {MAXIMUM_CONTROL_PAYLOAD} octets")));
            }
        }

        if self.opcode == Opcode::Close {
            Self::verify_close(&self.payload).map_err(|(_, error)| error)?;
        }

        // A payload an extension has transformed (compressed, say) is
        // checked by whoever transformed it, before it was.
        if self.opcode == Opcode::Text && self.fin && self.reserved == 0 && std::str::from_utf8(&self.payload).is_err() {
            return Err(Error::Protocol("a text message must be valid UTF-8".into()));
        }

        Ok(())
    }

    /// Applies a masking key in place, which also removes one.
    ///
    /// The key is applied a word at a time, with a byte loop for the tail.
    pub fn apply_mask(mask: [u8; 4], payload: &mut [u8]) {
        let [a, b, c, d] = mask;
        let key = u64::from_ne_bytes([a, b, c, d, a, b, c, d]);

        let (chunks, rest) = payload.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = (u64::from_ne_bytes(*chunk) ^ key).to_ne_bytes();
        }

        for (offset, octet) in rest.iter_mut().enumerate() {
            *octet ^= mask[offset & 3];
        }
    }

    /// Applies a masking key to part of a payload, `offset` octets in.
    ///
    /// The key repeats every four octets from the start of the payload, so
    /// a slice that starts elsewhere takes the key turned to match.
    pub fn apply_mask_at(mask: [u8; 4], offset: usize, payload: &mut [u8]) {
        let turned = std::array::from_fn(|index| mask[(offset + index) & 3]);
        Self::apply_mask(turned, payload);
    }

    /// The whole frame as its own buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 14);
        self.encode_into(&mut out);
        out
    }

    /// Appends the whole frame, masking the payload if a key is set.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let length = self.payload.len();

        out.reserve(length + 14);
        out.push(u8::from(self.fin) << 7 | self.reserved & FrameHead::RESERVED | self.opcode.code());

        let masked = u8::from(self.mask.is_some()) << 7;
        match length {
            0..=125 => out.push(masked | length as u8),
            126..=65_535 => {
                out.push(masked | 126);
                out.extend_from_slice(&(length as u16).to_be_bytes());
            }
            _ => {
                out.push(masked | 127);
                out.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }

        match self.mask {
            Some(mask) => {
                out.extend_from_slice(&mask);
                let start = out.len();
                out.extend_from_slice(&self.payload);
                Self::apply_mask(mask, &mut out[start..]);
            }
            None => out.extend_from_slice(&self.payload),
        }
    }

    /// Takes one frame off the front of a buffer, without copying its payload.
    ///
    /// `None` when the frame has not fully arrived; the buffer is left
    /// untouched so the call can be repeated as more octets come in. The
    /// payload is split out of the buffer in place and unmasked there.
    ///
    /// This is the one way to read a whole frame. Octets that are not in a
    /// buffer of their own can be read with [`FrameHead::decode`], which
    /// leaves the payload where it is, or copied into one first.
    ///
    /// # Errors
    ///
    /// As [`FrameHead::decode`].
    pub fn take(buffer: &mut BytesMut) -> Result<Option<Self>, Error> {
        Self::take_with(buffer, 0)
    }

    /// [`Frame::take`], with the reserved bits in `extensions` allowed, as
    /// [`FrameHead::decode_with`].
    ///
    /// # Errors
    ///
    /// As [`FrameHead::decode_with`].
    pub fn take_with(buffer: &mut BytesMut, extensions: u8) -> Result<Option<Self>, Error> {
        use bytes::Buf;

        let Some(head) = FrameHead::decode_with(buffer, extensions)? else {
            return Ok(None);
        };

        buffer.advance(head.start);
        let mut payload = buffer.split_to(head.length);
        if let Some(mask) = head.mask {
            Self::apply_mask(mask, &mut payload);
        }

        Ok(Some(Self { fin: head.fin, reserved: head.reserved, opcode: head.opcode, mask: head.mask, payload: payload.freeze() }))
    }

    /// Reads `N` octets at `offset`, or `None` when they are not all there.
    pub fn octets<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
        let end = offset.checked_add(N)?;
        data.get(offset..end).and_then(|slice| <[u8; N]>::try_from(slice).ok())
    }

    /// A fresh masking key.
    ///
    /// It has to be unpredictable: masking exists so that a client cannot be
    /// tricked into putting attacker-chosen octets on the wire verbatim, which
    /// a guessable key would undo.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no randomness is available.
    pub fn masking_key() -> Result<[u8; 4], Error> {
        let mut key = [0u8; 4];
        Frame::random(&mut key)?;
        Ok(key)
    }
}

/// Checks that text is UTF-8 while it arrives in pieces.
///
/// RFC 6455 §8.1 has an endpoint fail the connection as soon as text stops
/// being valid UTF-8, not only once the message is whole, so the check has to
/// run on each fragment — or each part of one — as it comes. A code point
/// split across two pieces is not an error: up to three octets of it are
/// carried over until the rest arrives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UTF8Validator {
    carry: [u8; 4],
    carried: usize,
}

impl UTF8Validator {
    /// A validator that has seen nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks the next piece of text.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the text so far cannot be the start
    /// of valid UTF-8, whatever follows.
    pub fn feed(&mut self, piece: &[u8]) -> Result<(), Error> {
        let invalid = || Error::Protocol("text is not valid UTF-8".into());
        let mut rest = piece;

        // Finish the code point carried from the last piece first, an octet
        // at a time, since how long it is depends on what arrives.
        while self.carried > 0 {
            let Some((&octet, after)) = rest.split_first() else {
                return Ok(());
            };

            self.carry[self.carried] = octet;
            self.carried += 1;
            rest = after;

            match std::str::from_utf8(&self.carry[..self.carried]) {
                Ok(_) => self.carried = 0,
                Err(error) if error.error_len().is_some() => return Err(invalid()),
                Err(_) if self.carried == self.carry.len() => return Err(invalid()),
                Err(_) => {}
            }
        }

        match std::str::from_utf8(rest) {
            Ok(_) => Ok(()),
            Err(error) if error.error_len().is_some() => Err(invalid()),
            Err(error) => {
                let tail = &rest[error.valid_up_to()..];
                self.carry[..tail.len()].copy_from_slice(tail);
                self.carried = tail.len();
                Ok(())
            }
        }
    }

    /// Checks that the text ended on a whole code point, and starts over.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the text ended part-way through one.
    pub fn finish(&mut self) -> Result<(), Error> {
        let carried = std::mem::take(&mut self.carried);
        match carried {
            0 => Ok(()),
            _ => Err(Error::Protocol("text ends part-way through a UTF-8 sequence".into())),
        }
    }
}

/// The HTTP/1.1 `Upgrade` handshake.
///
/// The client offers a nonce and the server answers with the accept key
/// derived from it, which is what shows the peer read the request rather than
/// having stumbled onto the port.
///
/// RFC 6455 §1.7 requires HTTP/1.1 or later: HTTP/1.0 has no `Upgrade` to
/// build on, so [`Handshake`] turns it away rather than trying this on it.
pub struct Upgrade;

impl Upgrade {
    /// The `Sec-WebSocket-Accept` value for a client's `Sec-WebSocket-Key`.
    ///
    /// The base64 of the SHA-1 of the key concatenated with [`GUID`]. This is
    /// not a security mechanism — it only shows the peer read the request and
    /// is speaking WebSocket rather than something that stumbled onto the port.
    pub fn accept_key(key: &str) -> String {
        Base64::encode(&SHA1::digest(format!("{key}{GUID}").as_bytes()))
    }

    /// A fresh `Sec-WebSocket-Key`: sixteen random octets, base64 encoded.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no randomness is available.
    pub fn nonce() -> Result<String, Error> {
        let mut key = [0u8; 16];
        Frame::random(&mut key)?;
        Ok(Base64::encode(&key))
    }

    /// The upgrade request that opens a WebSocket.
    pub fn request(host: &str, target: &str, key: &str, version: Version) -> Message {
        let mut headers = Headers::new();
        headers.append("host", host);
        headers.append("upgrade", PROTOCOL);
        headers.append("connection", "Upgrade");
        headers.append("sec-websocket-key", key);
        headers.append("sec-websocket-version", VERSION);

        let mut request = Message::request(Method::GET, target, version);
        request.headers = headers;
        request
    }

    /// The `101 Switching Protocols` that accepts an upgrade.
    pub fn response(key: &str, version: Version) -> Message {
        let mut headers = Headers::new();
        headers.append("upgrade", PROTOCOL);
        headers.append("connection", "Upgrade");
        headers.append("sec-websocket-accept", Self::accept_key(key));

        let mut response = Message::response(101, version);
        response.headers = headers;
        response
    }

    /// Checks an upgrade request and returns its `Sec-WebSocket-Key`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the request has no fields, is not a
    /// `GET`, does not ask for a WebSocket upgrade, offers a version other than
    /// [`VERSION`], or carries a key that is not sixteen base64 encoded octets.
    pub fn verify_request(request: &Message) -> Result<String, Error> {
        let headers = &request.headers;

        if request.method != Some(Method::GET) {
            return Err(Error::Protocol("a WebSocket handshake is a GET".into()));
        }

        if !Handshake::token_present(headers, "upgrade", PROTOCOL) || !Handshake::token_present(headers, "connection", "upgrade") {
            return Err(Error::Protocol("the request does not ask for an upgrade to WebSocket".into()));
        }

        if !headers.contains("host") {
            return Err(Error::Protocol("the request carries no Host (RFC 6455 §4.2.1)".into()));
        }

        // RFC 6455 §11.3.1 and §11.3.5: neither field may appear more than
        // once in a request.
        if Handshake::single(headers, "sec-websocket-version") != Some(VERSION) {
            return Err(Error::Protocol("the request does not offer WebSocket version 13 in exactly one Sec-WebSocket-Version".into()));
        }

        let key = Handshake::single(headers, "sec-websocket-key")
            .ok_or_else(|| Error::Protocol("the request carries no Sec-WebSocket-Key, or more than one".into()))?;

        if Base64::decode(key).map(|key| key.len()) != Ok(16) {
            return Err(Error::Protocol("Sec-WebSocket-Key is not sixteen base64 encoded octets".into()));
        }

        Ok(key.to_owned())
    }

    /// Checks the server's answer to an upgrade, and returns the subprotocol
    /// it selected from `offered`, the ones the request offered (see
    /// [`Handshake::selected_subprotocol`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the response has no fields, is not
    /// `101`, does not confirm the upgrade, carries a `Sec-WebSocket-Accept`
    /// that does not match the nonce that was sent, or selects an extension
    /// or a subprotocol that was not offered.
    pub fn verify_response<'a>(response: &Message, key: &str, offered: &[&'a str]) -> Result<Option<&'a str>, Error> {
        Self::verify_response_with(response, key, offered, None).map(|(subprotocol, _)| subprotocol)
    }

    /// [`Upgrade::verify_response`], for a request that offered
    /// permessage-deflate as `deflate` says (`None` when it offered no
    /// extension), returning what was agreed beside the subprotocol.
    ///
    /// # Errors
    ///
    /// As [`Upgrade::verify_response`], and as [`Deflate::accepted`] for the
    /// extension the server selected.
    pub fn verify_response_with<'a>(
        response: &Message,
        key: &str,
        offered: &[&'a str],
        deflate: Option<&DeflateConfig>,
    ) -> Result<(Option<&'a str>, Option<Deflate>), Error> {
        let headers = &response.headers;

        if response.status_code != Some(101) {
            return Err(Error::Protocol(format!("the server answered {:?} rather than 101", response.status_code)));
        }

        if !Handshake::token_present(headers, "upgrade", PROTOCOL) || !Handshake::token_present(headers, "connection", "upgrade") {
            return Err(Error::Protocol("the response does not confirm the upgrade".into()));
        }

        // RFC 6455 §11.3.3: Sec-WebSocket-Accept may not appear more than
        // once in a response.
        if Handshake::single(headers, "sec-websocket-accept") != Some(Self::accept_key(key).as_str()) {
            return Err(Error::Protocol("Sec-WebSocket-Accept does not match the nonce".into()));
        }

        let agreed = Deflate::accepted(headers, deflate)?;
        Ok((Handshake::selected_subprotocol(headers, offered)?, agreed))
    }
}

/// The extended `CONNECT` handshake, over HTTP/2 and HTTP/3.
///
/// There is no nonce and no accept key: the stream is already authenticated by
/// the connection it runs on, so the HTTP/1.1 proof of understanding is not
/// needed. Otherwise this mirrors [`Upgrade`] method for method.
pub struct Connect;

impl Connect {
    /// The extended `CONNECT` that opens a WebSocket.
    ///
    /// Nothing is assumed about the transport: the `:scheme` the request is
    /// framed with follows [`Message::security`], which the caller stamps from
    /// the connection this is going out over, so an extended `CONNECT` over a
    /// plaintext connection is not framed as though it were secure.
    ///
    /// [`Message::security`]: crate::types::Message::security
    pub fn request(authority: &str, target: &str, version: Version) -> Message {
        let mut headers = Headers::new();
        headers.append("host", authority);
        headers.append(":protocol", PROTOCOL);
        headers.append("sec-websocket-version", VERSION);

        let mut request = Message::request(Method::CONNECT, target, version);
        request.headers = headers;
        request
    }

    /// The `200 OK` that accepts an extended `CONNECT`.
    ///
    /// The caller must set [`Message::stream_id`] to the request's before
    /// sending.
    ///
    /// [`Message::stream_id`]: crate::types::Message::stream_id
    pub fn response(version: Version) -> Message {
        let mut response = Message::response(200, version);
        response.headers = Headers::new();
        response
    }

    /// Checks an extended `CONNECT` request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the request has no fields, is not a
    /// `CONNECT`, or does not name [`PROTOCOL`] in `:protocol`.
    pub fn verify_request(request: &Message) -> Result<(), Error> {
        let headers = &request.headers;

        if request.method != Some(Method::CONNECT) {
            return Err(Error::Protocol("an extended CONNECT is a CONNECT".into()));
        }

        if headers.get(":protocol") != Some(PROTOCOL) {
            return Err(Error::Protocol("the request does not name the WebSocket protocol".into()));
        }

        // RFC 8441 §5 keeps Sec-WebSocket-Version from RFC 6455, which says
        // it may not appear more than once in a request (§11.3.5).
        if Handshake::single(headers, "sec-websocket-version") != Some(VERSION) {
            return Err(Error::Protocol("the request does not offer WebSocket version 13".into()));
        }

        Ok(())
    }

    /// Checks the server's answer to an extended `CONNECT`, and returns the
    /// subprotocol it selected from `offered`, as [`Upgrade::verify_response`]
    /// does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for any status outside 2xx, and for an
    /// extension or a subprotocol that was not offered.
    pub fn verify_response<'a>(response: &Message, offered: &[&'a str]) -> Result<Option<&'a str>, Error> {
        Self::verify_response_with(response, offered, None).map(|(subprotocol, _)| subprotocol)
    }

    /// [`Connect::verify_response`], with permessage-deflate as
    /// [`Upgrade::verify_response_with`] has it.
    ///
    /// # Errors
    ///
    /// As [`Connect::verify_response`], and as [`Deflate::accepted`].
    pub fn verify_response_with<'a>(
        response: &Message,
        offered: &[&'a str],
        deflate: Option<&DeflateConfig>,
    ) -> Result<(Option<&'a str>, Option<Deflate>), Error> {
        match response.status_code {
            Some(200..=299) => {}
            status_code => return Err(Error::Protocol(format!("the server answered {status_code:?} rather than 2xx"))),
        }

        let agreed = Deflate::accepted(&response.headers, deflate)?;
        Ok((Handshake::selected_subprotocol(&response.headers, offered)?, agreed))
    }
}

/// The handshake, whichever version it arrives on.
///
/// Dispatches to [`Upgrade`] for HTTP/1.x and to [`Connect`] above it, so a
/// caller that does not care which one it got need not ask.
pub struct Handshake;

impl Handshake {
    /// Fails a handshake whose answer selects an extension, for a request
    /// that offered none.
    ///
    /// RFC 6455 §4.1 step 5 says a client MUST fail the connection when the
    /// server selects an extension it did not offer, and accepting it would
    /// only mean failing on the first frame with a reserved bit set instead.
    /// A request that offered permessage-deflate is checked by
    /// [`Deflate::accepted`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `Sec-WebSocket-Extensions` is present.
    pub fn refuse_extensions(headers: &Headers) -> Result<(), Error> {
        if headers.contains("sec-websocket-extensions") {
            return Err(Error::Protocol("the server selected a WebSocket extension that was not offered".into()));
        }

        Ok(())
    }

    /// Offers permessage-deflate in a handshake request's
    /// `Sec-WebSocket-Extensions`, as [`Deflate::offer`] words it. Offering
    /// none (`None`) leaves the field out.
    pub fn offer_deflate(headers: &mut Headers, deflate: Option<&DeflateConfig>) {
        if let Some(config) = deflate {
            headers.append("sec-websocket-extensions", Deflate::offer(config));
        }
    }

    /// Offers subprotocols in a handshake request's
    /// `Sec-WebSocket-Protocol`, most preferred first (RFC 6455 §4.1 item
    /// 10). Offering none leaves the field out.
    pub fn offer_subprotocols(headers: &mut Headers, offered: &[&str]) {
        if !offered.is_empty() {
            headers.append("sec-websocket-protocol", offered.join(", "));
        }
    }

    /// The subprotocol a server picks for a handshake request: the first of
    /// `supported` — so in the server's own order of preference — that the
    /// request offers, or `None` when they share none.
    ///
    /// RFC 6455 §4.2.2 /subprotocol/ leaves the choice to the server, and
    /// allows it to select none, in which case the field is left out of the
    /// answer and the client decides whether to go on without one. Names are
    /// compared exactly, as the client will compare the answer.
    pub fn select_subprotocol(request: &Headers, supported: &[&'static str]) -> Option<&'static str> {
        let offered = || request.get_all("sec-websocket-protocol").flat_map(|value| value.split(',')).map(|value| value.trim_matches([' ', '\t']));
        supported.iter().copied().find(|candidate| offered().any(|name| name == *candidate))
    }

    /// The subprotocol a server's answer selected, checked against `offered`,
    /// the ones the request offered.
    ///
    /// RFC 6455 §4.1 item 6 (client requirements after the handshake): a
    /// `Sec-WebSocket-Protocol` naming a subprotocol the request did not offer
    /// fails the connection. RFC 6455 §4.2.2 has the server answer with one
    /// value, so a list or a repeated field is refused too. RFC 8441 §5 and
    /// RFC 9220 §3 keep the field, and this rule, for HTTP/2 and HTTP/3.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the answer selects anything but one of
    /// `offered`.
    pub fn selected_subprotocol<'a>(response: &Headers, offered: &[&'a str]) -> Result<Option<&'a str>, Error> {
        // Counted and compared as held: a value that is not UTF-8 is a
        // selection that was not offered, not one that was not made.
        let mut values = response.get_all_bytes("sec-websocket-protocol");

        let Some(selected) = values.next() else {
            return Ok(None);
        };

        if values.next().is_some() {
            return Err(Error::Protocol("the server selected more than one subprotocol".into()));
        }

        let selected = Scan::trim_whitespace(selected);

        offered
            .iter()
            .copied()
            .find(|candidate| candidate.as_bytes() == selected)
            .map(Some)
            .ok_or_else(|| Error::Protocol(format!("the server selected subprotocol \"{}\", which was not offered", selected.escape_ascii())))
    }

    /// Whether a handshake offers the WebSocket version this end speaks,
    /// over a version of HTTP that carries a handshake at all.
    ///
    /// What [`Handshake::answer`] tells a malformed handshake (400) from one
    /// it cannot speak (426) by.
    pub fn version_offered(request: &Message) -> bool {
        request.version != Version::V1_0 && request.headers.get_all("sec-websocket-version").any(|version| version == VERSION)
    }

    /// The `400 Bad Request` refusing a handshake that is malformed — one
    /// with no `Sec-WebSocket-Key`, say — rather than of a version this end
    /// does not speak (RFC 6455 §4.2.1 and §4.2.2).
    pub fn malformed(request: &Message, version: Version) -> Message {
        let mut response = Message::response(400, version);
        response.stream_id = request.stream_id;
        response.headers = Headers::new();
        response
    }

    /// Whether a request is asking for a WebSocket.
    ///
    /// A cheap test meant for routing; it does not check that the handshake is
    /// well formed. Use [`Handshake::verify`] before accepting one.
    ///
    /// The two ways in are enumerated rather than assumed: HTTP/1.1 asks with
    /// the RFC 6455 §4.1 upgrade, and HTTP/2 and HTTP/3 with the extended
    /// `CONNECT` of RFC 8441 and RFC 9220. HTTP/1.0 has neither, and is turned
    /// away rather than being taken for HTTP/1.1. A version that bootstraps
    /// WebSocket some third way has to be added here rather than falling into
    /// either.
    pub fn requested(request: &Message) -> bool {
        Self::requested_by(request.version, request.method, &request.headers)
    }

    /// [`Handshake::requested`], from the parts of a request it looks at.
    pub fn requested_by(version: Version, method: Option<Method>, headers: &Headers) -> bool {
        match version {
            Version::V1_1 => {
                method == Some(Method::GET) && Self::token_present(headers, "upgrade", PROTOCOL) && Self::token_present(headers, "connection", "upgrade")
            }
            Version::V2_0 | Version::V3_0 => method == Some(Method::CONNECT) && headers.get(":protocol") == Some(PROTOCOL),
            Version::V1_0 => false,
        }
    }

    /// Checks a WebSocket handshake.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a version that carries no WebSocket
    /// handshake at all, and otherwise as [`Upgrade::verify_request`] for
    /// HTTP/1.1 and [`Connect::verify_request`] above it.
    pub fn verify(request: &Message) -> Result<(), Error> {
        match request.version {
            Version::V1_1 => Upgrade::verify_request(request).map(|_| ()),
            Version::V2_0 | Version::V3_0 => Connect::verify_request(request),
            Version::V1_0 => Err(Error::Protocol("WebSocket needs HTTP/1.1 or later".into())),
        }
    }

    /// The `426 Upgrade Required` refusing a WebSocket handshake of a version
    /// this end does not speak, or that carries none.
    ///
    /// [`Message::upgrade_required`] with what WebSocket owes on top: the
    /// `Sec-WebSocket-Version` the client should retry with (RFC 6455 §4.2.2
    /// item 4 and §4.4). A handshake that offers the right version but is
    /// otherwise malformed is answered with [`Handshake::malformed`] instead.
    pub fn refusal(request: &Message, version: Version) -> Message {
        let mut response = Message::upgrade_required(request, version, PROTOCOL);
        response.headers.append("sec-websocket-version", VERSION);
        response
    }

    /// Answers a WebSocket handshake on a server connection.
    ///
    /// A handshake that checks out upgrades the connection into the returned
    /// socket. One that does not is answered, and the connection handed back
    /// to keep serving: with [`Handshake::refusal`] (426) when it does not
    /// offer the WebSocket version this end speaks, with
    /// [`Handshake::malformed`] (400) when it does but is otherwise malformed,
    /// and with [`Handshake::forbidden`] (403) when it comes from an origin
    /// [`WebSocketLimits::origins`] does not permit.
    pub async fn answer(connection: AnyConnection, request: &mut Message, limits: impl Into<WebSocketLimits>) -> Answer {
        let mut connection = connection;
        let limits = limits.into();

        let refusal = if Self::verify(request).is_err() {
            Some(match Self::version_offered(request) {
                true => Self::malformed(request, connection.version()),
                false => Self::refusal(request, connection.version()),
            })
        } else if limits.origins.is_some_and(|origins| !origins.permits(request)) {
            Some(Self::forbidden(request, connection.version()))
        } else {
            None
        };

        if let Some(refusal) = refusal {
            return match connection.send(refusal).await {
                Ok(()) => Answer::Refused(connection),
                Err(_) => Answer::Failed,
            };
        }

        match connection.accept_websocket(request, limits).await {
            Ok(socket) => Answer::Accepted(socket),
            Err(_) => Answer::Failed,
        }
    }

    /// The value of field `name` when exactly one field line carries it, and
    /// `None` when none or several do.
    ///
    /// RFC 6455 §11.3 says `Sec-WebSocket-Key`, `Sec-WebSocket-Accept` and
    /// (in a request) `Sec-WebSocket-Version` MUST NOT appear more than once;
    /// a handshake that repeats one is malformed, not read by its first
    /// value.
    pub fn single<'a>(headers: &'a Headers, name: &'a str) -> Option<&'a str> {
        let mut values = headers.get_all(name);
        let value = values.next()?;
        values.next().is_none().then_some(value)
    }

    /// Whether a field carries a token, across repeats and comma-separated
    /// lists.
    ///
    /// Matching ignores case, as these tokens are case-insensitive.
    pub fn token_present(headers: &Headers, name: &str, token: &str) -> bool {
        headers.get_all(name).flat_map(|value| value.split(',')).any(|value| value.trim().eq_ignore_ascii_case(token))
    }
}

/// What answering a WebSocket handshake left behind.
#[allow(clippy::large_enum_variant)]
pub enum Answer {
    /// The upgrade was accepted; the connection has become this socket.
    Accepted(WebSocketConnection<Box<dyn Transport>>),
    /// The handshake did not check out; the refusal was sent and the
    /// connection keeps serving.
    Refused(AnyConnection),
    /// The connection failed while answering, and is gone.
    Failed,
}

impl AnyConnection {
    /// Accepts a WebSocket handshake and takes the connection over.
    ///
    /// What the socket ends up running over depends on the version: HTTP/1.1
    /// gives up its transport along with anything already buffered, while
    /// HTTP/2 and HTTP/3 tunnel the request's stream and the connection keeps
    /// running.
    ///
    /// This handle is consumed either way, so a caller that wants to keep
    /// serving the other streams takes another first
    /// ([`AnyConnection::share`]).
    ///
    /// A handshake from an origin [`WebSocketLimits::origins`] does not
    /// permit is answered with [`Handshake::forbidden`] before failing. The
    /// subprotocol is the first of [`WebSocketLimits::subprotocols`] the
    /// request offers ([`Handshake::select_subprotocol`]), if any, and is
    /// what [`WebSocketConnection::subprotocol`] reports.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the handshake does not check out, its
    /// origin is not permitted, or the request names no stream, and otherwise
    /// as [`AnyConnection::finish_request`], [`Connection::send`] and
    /// [`AnyConnection::into_transport`].
    pub async fn accept_websocket(self, request: &mut Message, limits: impl Into<WebSocketLimits>) -> Result<WebSocketConnection<Box<dyn Transport>>, Error> {
        let id = self.id();
        let limits = limits.into();
        let mut connection = self;

        if limits.origins.is_some_and(|origins| !origins.permits(request)) {
            connection.send(Handshake::forbidden(request, connection.version())).await?;
            return Err(Error::Protocol("the handshake comes from an origin that is not allowed".into()));
        }

        let subprotocol = Handshake::select_subprotocol(&request.headers, limits.subprotocols);
        let deflate = limits.deflate().and_then(|config| Deflate::accept(&request.headers, &config));

        let mut response = match connection.version() {
            Version::V1_1 => {
                let key = Upgrade::verify_request(request)?;
                Upgrade::response(&key, connection.version())
            }

            Version::V2_0 | Version::V3_0 => {
                Connect::verify_request(request)?;
                let stream_id = request.stream_id.ok_or_else(|| Error::Protocol("the request names no stream".into()))?;

                let mut response = Connect::response(connection.version());
                response.stream_id = Some(stream_id);
                response
            }

            Version::V1_0 => return Err(Error::Protocol("WebSocket needs HTTP/1.1 or later".into())),
        };

        if let Some(subprotocol) = subprotocol {
            response.headers.append("sec-websocket-protocol", subprotocol);
        }
        if let Some((_, answer)) = &deflate {
            response.headers.append("sec-websocket-extensions", answer.as_str());
        }
        connection.finish_request(request).await?;
        connection.send(response).await?;

        let (transport, buffered) = connection.into_transport(request)?;

        let socket = match buffered {
            Some(buffer) => WebSocketConnection::resume(transport, Role::Origin, id, limits, buffer),
            None => WebSocketConnection::new(transport, Role::Origin, id, limits),
        };
        Ok(socket.with_subprotocol(subprotocol).with_deflate(deflate.map(|(agreed, _)| agreed)))
    }

    /// Opens a WebSocket and takes the connection over.
    ///
    /// The client-side counterpart of [`AnyConnection::accept_websocket`], and
    /// it takes the connection over in the same way. The request offers
    /// [`WebSocketLimits::subprotocols`], and the one the server selected is
    /// what [`WebSocketConnection::subprotocol`] reports.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no randomness is available for the nonce,
    /// [`Error::Protocol`] when the server's answer does not check out or
    /// names no stream, as [`AnyConnection::extended_connect`] over HTTP/2
    /// and HTTP/3 — which waits up to [`WebSocketLimits::read_timeout`] for
    /// the server to allow the handshake — and otherwise as
    /// [`AnyConnection::request_switch`] and [`AnyConnection::into_transport`].
    pub async fn open_websocket(
        self,
        authority: &str,
        target: &str,
        limits: impl Into<WebSocketLimits>,
    ) -> Result<WebSocketConnection<Box<dyn Transport>>, Error> {
        let limits = limits.into();
        let options =
            WebSocketOptions { protocols: limits.subprotocols.iter().map(|protocol| (*protocol).to_owned()).collect(), ..WebSocketOptions::default() };
        let (socket, _) = self.open_websocket_with(authority, target, limits, &options).await?;
        Ok(socket)
    }

    /// [`AnyConnection::open_websocket`], with the fields and subprotocols
    /// `options` gives, handing back the server's answer to the handshake
    /// beside the socket — its `Set-Cookie` fields, say.
    ///
    /// `options.protocols` replaces [`WebSocketLimits::subprotocols`] as the
    /// offer, and the one the server selected must be among them (RFC 6455
    /// §4.1 item 6 of the client's checks). `options.headers` go out on the
    /// handshake request beside its own fields.
    ///
    /// # Errors
    ///
    /// As [`AnyConnection::open_websocket`], and [`Error::Invalid`] when
    /// `options` names a field the handshake sets itself
    /// ([`WebSocketOptions::RESERVED`]) or a subprotocol that is not a token
    /// (RFC 6455 §4.1 item 10).
    pub async fn open_websocket_with(
        self,
        authority: &str,
        target: &str,
        limits: impl Into<WebSocketLimits>,
        options: &WebSocketOptions,
    ) -> Result<(WebSocketConnection<Box<dyn Transport>>, Message), Error> {
        options.check()?;

        let id = self.id();
        let limits = limits.into();
        let mut connection = self;

        let offered: Vec<&str> = options.protocols.iter().map(String::as_str).collect();
        let deflate = limits.deflate().filter(|_| Deflate::available());

        let (mut response, subprotocol, agreed) = match connection.version() {
            Version::V1_1 => {
                let key = Upgrade::nonce()?;
                let mut request = Upgrade::request(authority, target, &key, connection.version());
                Handshake::offer_subprotocols(&mut request.headers, &offered);
                Handshake::offer_deflate(&mut request.headers, deflate.as_ref());
                options.apply(&mut request.headers);

                let response = connection.request_switch(request).await?;
                let (subprotocol, agreed) = Upgrade::verify_response_with(&response, &key, &offered, deflate.as_ref())?;
                (response, subprotocol.map(str::to_owned), agreed)
            }

            Version::V2_0 | Version::V3_0 => {
                // RFC 8441 §3 and RFC 9220 §3: no `:protocol` before the
                // server has said it understands one.
                connection.extended_connect(limits.read_timeout).await?;

                let mut request = Connect::request(authority, target, connection.version());
                Handshake::offer_subprotocols(&mut request.headers, &offered);
                Handshake::offer_deflate(&mut request.headers, deflate.as_ref());
                options.apply(&mut request.headers);
                request.security = connection.security();

                let response = connection.request_switch(request).await?;
                let (subprotocol, agreed) = Connect::verify_response_with(&response, &offered, deflate.as_ref())?;

                if response.stream_id.is_none() {
                    return Err(Error::Protocol("the response names no stream".into()));
                }
                (response, subprotocol.map(str::to_owned), agreed)
            }

            Version::V1_0 => return Err(Error::Protocol("WebSocket needs HTTP/1.1 or later".into())),
        };

        let (transport, buffered) = connection.into_transport(&mut response)?;

        let socket = match buffered {
            Some(buffer) => WebSocketConnection::resume(transport, Role::UserAgent, id, limits, buffer),
            None => WebSocketConnection::new(transport, Role::UserAgent, id, limits),
        };
        Ok((socket.with_subprotocol(subprotocol).with_deflate(agreed), response))
    }
}

/// What a client adds to the WebSocket handshake it opens: fields of its
/// own and the subprotocols it offers. See
/// [`AnyConnection::open_websocket_with`] and
/// [`Client::websocket_with`](crate::api::client::Client::websocket_with).
#[derive(Debug, Clone, Default)]
pub struct WebSocketOptions {
    /// Fields to send on the handshake request beside its own, such as
    /// `Authorization` or `Origin`. A field the handshake sets itself is
    /// refused rather than sent twice.
    pub headers: Headers,
    /// The subprotocols to offer, most preferred first (RFC 6455 §4.1 item
    /// 10), each a token. Empty offers none.
    pub protocols: Vec<String>,
}

impl WebSocketOptions {
    /// The fields the handshake writes itself, in every version, which
    /// [`WebSocketOptions::headers`] may not carry: a second `Upgrade` or
    /// `Sec-WebSocket-Key` would make the handshake mean something else
    /// (RFC 6455 §4.1), and the subprotocols go in
    /// [`WebSocketOptions::protocols`]. `Sec-WebSocket-Extensions` is here
    /// because the extensions offered are the ones this crate speaks, from
    /// [`WebSocketLimits::websocket_deflate`].
    pub const RESERVED: [&'static str; 9] = [
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
        "content-length",
        "transfer-encoding",
    ];

    /// Checks the options before anything is sent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a reserved field, and for a
    /// subprotocol that is empty or not a token (RFC 6455 §4.1 item 10 asks
    /// for the `token` of RFC 9110 §5.6.2), or offered twice.
    pub fn check(&self) -> Result<(), Error> {
        for (name, _) in self.headers.iter_bytes() {
            if Self::RESERVED.iter().any(|reserved| reserved.eq_ignore_ascii_case(name)) {
                return Err(Error::Invalid(format!("the WebSocket handshake sets {name} itself")));
            }
        }

        for (index, protocol) in self.protocols.iter().enumerate() {
            if !crate::versions::h1::Octets::is_token(protocol) {
                return Err(Error::Invalid(format!("subprotocol {protocol:?} is not a token")));
            }
            if self.protocols[..index].contains(protocol) {
                return Err(Error::Invalid(format!("subprotocol {protocol:?} is offered twice")));
            }
        }

        Ok(())
    }

    /// Adds [`WebSocketOptions::headers`] to a handshake request's fields.
    pub fn apply(&self, headers: &mut Headers) {
        for (name, value) in self.headers.iter_bytes() {
            headers.append(name, value);
        }
    }
}

/// Which origins a server lets open a WebSocket.
///
/// RFC 6455 §10.2: a browser sends the `Origin` of the page that asked for
/// the socket, and a server that must not be reached from other sites'
/// pages — one that trusts cookies, most of all — checks it. Set as
/// [`WebSocketLimits::origins`], it is checked by
/// [`AnyConnection::accept_websocket`] and [`Handshake::answer`], which turn
/// an origin it does not permit away with `403 Forbidden` (RFC 6455 §4.2.2).
///
/// [`Origins::SAME_ORIGIN`] is the default: a page may open a socket to the
/// host that served it and to no other, the policy browsers apply to
/// `fetch` without CORS. Cross-site WebSocket hijacking is then closed
/// without any configuration, and a server reached from other origins lists
/// them in [`Origins::allowed`].
///
/// The list is `'static` so that [`WebSocketLimits`] stays a plain value that
/// is copied wherever a connection is built; a list read at run time is
/// leaked once, at start-up, with [`Box::leak`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origins {
    /// The origins accepted, as RFC 6454 §6.2 serialises them — such as
    /// `https://example.com` or `http://localhost:8080` — compared ignoring
    /// ASCII case. `null` accepts the opaque origin a sandboxed page sends.
    pub allowed: &'static [&'static str],
    /// Whether a handshake that carries no `Origin` is accepted.
    ///
    /// A browser always sends one (RFC 6455 §4.1 item 8), so a handshake
    /// without comes from some other client, which can claim any origin it
    /// likes; the check protects browsers' users, not the server.
    pub absent: bool,
    /// Whether an `Origin` naming the host the request was sent to is
    /// accepted as well, whatever [`Origins::allowed`] lists; see
    /// [`Handshake::same_origin`].
    pub same_origin: bool,
}

impl Origins {
    /// The default policy: the request's own host, and handshakes that carry
    /// no `Origin`.
    pub const SAME_ORIGIN: Self = Self { allowed: &[], absent: true, same_origin: true };

    /// Accepts exactly `allowed`, and handshakes that carry no `Origin`.
    ///
    /// The request's own host is not added: list it too if pages it serves
    /// open sockets, or use [`Origins::with_same_origin`].
    pub const fn new(allowed: &'static [&'static str]) -> Self {
        Self { allowed, absent: true, same_origin: false }
    }

    /// Accepts `allowed` and the request's own host, and handshakes that
    /// carry no `Origin`.
    pub const fn with_same_origin(allowed: &'static [&'static str]) -> Self {
        Self { allowed, absent: true, same_origin: true }
    }

    /// Whether `request` comes from an origin this accepts.
    pub fn permits(&self, request: &Message) -> bool {
        Handshake::origin_allowed(&request.headers, self.allowed, self.absent)
            || (self.same_origin && Handshake::same_origin(&request.headers, request.security.secure))
    }
}

impl Handshake {
    /// Whether a handshake's `Origin` is one of `allowed`.
    ///
    /// `headers` are the handshake request's — `&request.headers` inside
    /// [`Handler::accept_websocket`], which is where this check belongs.
    /// `absent` decides a handshake that carries none. More than one `Origin`
    /// is refused, since RFC 6454 §7.3 lets a user agent send only one and
    /// there is no telling which the server should believe.
    ///
    /// [`Handler::accept_websocket`]: crate::api::server::Handler::accept_websocket
    pub fn origin_allowed(headers: &Headers, allowed: &[&str], absent: bool) -> bool {
        // Counted as held, so an `Origin` that is not UTF-8 is one that is
        // not allowed rather than one that is absent.
        let mut values = headers.get_all_bytes("origin");

        let Some(origin) = values.next() else {
            return absent;
        };

        if values.next().is_some() {
            return false;
        }

        let Ok(origin) = std::str::from_utf8(origin) else {
            return false;
        };

        let origin = origin.trim();
        allowed.iter().any(|candidate| candidate.trim().eq_ignore_ascii_case(origin))
    }

    /// Whether a handshake's `Origin` names the host it was sent to.
    ///
    /// The origin's host and port (RFC 6454 §6.2's serialisation, after the
    /// scheme) are compared with the request's `Host` — which also carries a
    /// received `:authority` — ignoring ASCII case, with a port that is the
    /// default for the scheme left out on either side (the request's scheme
    /// is `https` over TLS and, in plaintext, taken to be the origin's, as a
    /// TLS-terminating proxy forwards it). The scheme is compared
    /// only when `secure`: a request that arrived over TLS must come from an
    /// `https` page, while one that arrived in plaintext may come from either,
    /// since a proxy that terminates TLS in front of the server hands on an
    /// `https` page's request as plaintext. An `Origin` that is absent,
    /// repeated, `null`, or not an `http`/`https` origin, or a request without
    /// exactly one `Host`, is never the same origin.
    pub fn same_origin(headers: &Headers, secure: bool) -> bool {
        // Counted as held, so a field that is not UTF-8 still counts, and
        // then fails to name anything.
        let mut origins = headers.get_all_bytes("origin");
        let mut hosts = headers.get_all_bytes("host");

        let (Some(origin), None, Some(host), None) = (origins.next(), origins.next(), hosts.next(), hosts.next()) else {
            return false;
        };

        let (Ok(origin), Ok(host)) = (std::str::from_utf8(origin), std::str::from_utf8(host)) else {
            return false;
        };

        let Some((scheme, authority)) = origin.trim().split_once("://") else {
            return false;
        };

        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" if !secure => false,
            _ => return false,
        };

        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return false;
        }

        // Over TLS the request's own scheme is https. In plaintext it may
        // still be the page's: a proxy that terminated TLS for an https page
        // may forward `Host` with the public port (`:443`) spelled out.
        let origin_port = if https { ":443" } else { ":80" };
        let host_port = if secure { ":443" } else { origin_port };
        let origin_authority = authority.strip_suffix(origin_port).unwrap_or(authority);
        let host = host.trim();
        let host_authority = host.strip_suffix(host_port).unwrap_or(host);

        !host_authority.is_empty() && origin_authority.eq_ignore_ascii_case(host_authority)
    }

    /// The `403 Forbidden` turning away a handshake from an origin that is
    /// not allowed.
    pub fn forbidden(request: &Message, version: Version) -> Message {
        let mut response = Message::response(403, version);
        response.stream_id = request.stream_id;
        response.headers = Headers::new();
        response
    }
}

/// One whole WebSocket message: text or binary.
///
/// What [`WebSocketConnection::read`] returns and
/// [`WebSocketConnection::write`] takes. Text is checked to be UTF-8 on the
/// way in (RFC 6455 §8.1), so a [`WebSocketMessage::Text`] always holds a
/// valid string. The Python bindings use `str` and `bytes` for the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSocketMessage {
    /// A text message.
    Text(String),
    /// A binary message.
    Binary(Bytes),
}

impl WebSocketMessage {
    /// The opcode the message is sent with.
    pub fn opcode(&self) -> Opcode {
        match self {
            Self::Text(_) => Opcode::Text,
            Self::Binary(_) => Opcode::Binary,
        }
    }

    /// The message's payload as octets.
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Text(text) => Bytes::from(text.into_bytes()),
            Self::Binary(data) => data,
        }
    }

    /// The message a received data frame's opcode and payload make, or
    /// `None` for a control frame.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a text payload is not UTF-8.
    ///
    /// The payload of a text message is checked here even when
    /// [`WebSocketReader::receive`] already checked it, because this takes
    /// any payload and the check is what makes the `String` without
    /// `unsafe`. It is moved, not copied, when nothing else shares its
    /// octets; a payload still sharing the read buffer is copied once.
    pub fn from_frame(opcode: Opcode, payload: Bytes) -> Result<Option<Self>, Error> {
        match opcode {
            Opcode::Text => match String::from_utf8(Vec::from(payload)) {
                Ok(text) => Ok(Some(Self::Text(text))),
                Err(_) => Err(Error::Protocol("a text message is not UTF-8".into())),
            },
            Opcode::Binary => Ok(Some(Self::Binary(payload))),
            _ => Ok(None),
        }
    }
}

impl From<String> for WebSocketMessage {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&str> for WebSocketMessage {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<Bytes> for WebSocketMessage {
    fn from(data: Bytes) -> Self {
        Self::Binary(data)
    }
}

impl From<Vec<u8>> for WebSocketMessage {
    fn from(data: Vec<u8>) -> Self {
        Self::Binary(Bytes::from(data))
    }
}

impl From<&[u8]> for WebSocketMessage {
    fn from(data: &[u8]) -> Self {
        Self::Binary(Bytes::copy_from_slice(data))
    }
}

/// The ceilings a [`WebSocketConnection`] keeps itself under.
///
/// The socket's own, so this module reads as the WebSocket library it is:
/// RFC 6455 framing has nothing to say about QPACK tables or HTTP/2 windows,
/// and none of them appear here. [`Limits`] converts into one for a caller
/// configuring everything at once.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WebSocketLimits {
    /// In bytes, the largest message that may be reassembled.
    pub max_message_size: u64,
    /// The number of continuation frames allowed in one message.
    pub websocket_max_fragments: u32,
    /// In seconds, how long a close waits for the peer to echo it back.
    pub websocket_linger_timeout: f64,
    /// In seconds, how long one read may wait for more octets.
    pub read_timeout: f64,
    /// In seconds, how long one frame may take to write.
    pub write_timeout: f64,
    /// In bytes, how much room each read from the transport is given.
    pub read_chunk_size: u64,
    /// In bytes, the buffer size above which an idle socket gives memory back.
    pub idle_capacity: u64,
    /// The origins a server accepts a handshake from, or `None` to accept
    /// any. [`Origins::SAME_ORIGIN`] by default, so only pages from the host
    /// the request was sent to may open a socket.
    pub origins: Option<Origins>,
    /// The subprotocols (RFC 6455 §1.9) this end speaks, most preferred
    /// first; none by default.
    ///
    /// A client offers them all in `Sec-WebSocket-Protocol` and fails the
    /// handshake if the server selects anything else; a server selects the
    /// first of them the client offered. Either way the outcome is
    /// [`WebSocketConnection::subprotocol`]. `'static` for the reason
    /// [`Origins`] gives.
    pub subprotocols: &'static [&'static str],
    /// Whether permessage-deflate (RFC 7692) is offered (by a client) and
    /// accepted (by a server); off by default. See
    /// [`Limits::websocket_deflate`].
    pub websocket_deflate: bool,
    /// Whether this end gives up the compression window between messages;
    /// see [`DeflateConfig::no_context_takeover`].
    pub websocket_deflate_no_context_takeover: bool,
    /// The DEFLATE level messages are compressed at, 0 to 9.
    pub deflate_level: u32,
}

impl WebSocketLimits {
    /// What this end asks of permessage-deflate, or `None` when it is not to
    /// be negotiated.
    pub fn deflate(&self) -> Option<DeflateConfig> {
        self.websocket_deflate.then_some(DeflateConfig { level: self.deflate_level, no_context_takeover: self.websocket_deflate_no_context_takeover })
    }

    /// [`WebSocketLimits::websocket_linger_timeout`] as a [`Duration`].
    ///
    /// Zero, or anything below or not a number, means not waiting at all,
    /// and a value too large for a [`Duration`] waits as long as one can.
    pub fn linger(&self) -> Duration {
        let seconds = if self.websocket_linger_timeout.is_nan() { 0.0 } else { self.websocket_linger_timeout.max(0.0) };
        Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX)
    }
}

impl Default for WebSocketLimits {
    fn default() -> Self {
        Limits::default().into()
    }
}

impl From<Limits> for WebSocketLimits {
    fn from(limits: Limits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            websocket_max_fragments: limits.websocket_max_fragments,
            websocket_linger_timeout: limits.websocket_linger_timeout,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            read_chunk_size: limits.read_chunk_size,
            idle_capacity: limits.idle_capacity,
            origins: Some(Origins::SAME_ORIGIN),
            subprotocols: &[],
            websocket_deflate: limits.websocket_deflate,
            websocket_deflate_no_context_takeover: limits.websocket_deflate_no_context_takeover,
            deflate_level: limits.deflate_level,
        }
    }
}

/// Which close frames have crossed a connection so far.
///
/// Shared by the two halves of one connection, so either can tell whether the
/// closing handshake has begun without waiting for the other.
#[derive(Debug, Default)]
pub struct CloseState {
    /// Whether this end has sent its close frame.
    sent: AtomicBool,
    /// Whether the peer's close frame has arrived.
    received: AtomicBool,
    /// Whether the transport has been shut down for writing.
    shut: AtomicBool,
}

impl CloseState {
    /// No close frame either way yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this end has sent its close frame.
    pub fn sent(&self) -> bool {
        self.sent.load(Ordering::Acquire)
    }

    /// Whether the peer's close frame has arrived.
    pub fn received(&self) -> bool {
        self.received.load(Ordering::Acquire)
    }

    /// Whether the closing handshake has begun, from either end.
    pub fn closing(&self) -> bool {
        self.sent() || self.received()
    }

    /// Notes that this end has sent its close frame.
    pub fn mark_sent(&self) {
        self.sent.store(true, Ordering::Release);
    }

    /// Notes that the peer's close frame has arrived.
    pub fn mark_received(&self) {
        self.received.store(true, Ordering::Release);
    }

    /// Whether the transport has been shut down for writing, after which
    /// the connection is over as far as this end is concerned.
    pub fn shut_down(&self) -> bool {
        self.shut.load(Ordering::Acquire)
    }

    /// Notes that the transport has been shut down for writing.
    pub fn mark_shut_down(&self) {
        self.shut.store(true, Ordering::Release);
    }
}

/// Writes whole frames to a byte stream.
///
/// Every frame goes out whole, and nothing else goes out until it has: a
/// frame is encoded into a buffer the sink keeps ([`FrameSink::begin`]) and
/// written from there ([`FrameSink::finish`]), remembering how far it got. A
/// write that was cut off part-way — its future was dropped, or it ran past
/// the write timeout — leaves the rest of the frame in that buffer, and the
/// next call finishes it before beginning anything new, so the peer never
/// reads half a frame followed by the start of another. Only a transport
/// that failed leaves the sink refusing every later frame with
/// [`Error::Closed`]; so does a close frame, after which RFC 6455 §5.5.1
/// lets nothing more be sent.
///
/// Frames are checked on the way out as they are on the way in
/// ([`Frame::verify_outgoing`]).
pub struct FrameSink<W> {
    sink: W,
    role: Role,
    write_timeout: f64,
    idle_capacity: usize,
    pending: Vec<u8>,
    written: usize,
    unflushed: bool,
    sent_close: bool,
    broken: bool,
}

impl<W> FrameSink<W>
where
    W: AsyncWrite + Unpin,
{
    /// Frames for `sink`, masked as `role` requires, each given
    /// `write_timeout` seconds to go out.
    pub fn new(sink: W, role: Role, write_timeout: f64) -> Self {
        let idle_capacity = crate::types::Limits::default().idle_capacity as usize;
        Self { sink, role, write_timeout, idle_capacity, pending: Vec::new(), written: 0, unflushed: false, sent_close: false, broken: false }
    }

    /// Gives back the frame buffer's memory once a frame is fully written and
    /// the buffer has grown past `idle_capacity` octets.
    pub fn with_idle_capacity(mut self, idle_capacity: usize) -> Self {
        self.idle_capacity = idle_capacity;
        self
    }

    /// Which end of the connection this writes for, which decides masking.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether a close frame has been begun, after which nothing more is.
    pub fn sent_close(&self) -> bool {
        self.sent_close
    }

    /// Whether the transport failed, leaving the stream unusable.
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// How many octets the frame buffer is holding on to.
    pub fn buffered_capacity(&self) -> usize {
        self.pending.capacity()
    }

    /// Whether part of a frame is still to go out.
    pub fn pending(&self) -> bool {
        self.written < self.pending.len() || self.unflushed
    }

    /// Encodes `frame` to go out next, without writing anything yet.
    ///
    /// The mask is set from the role, whatever the frame carried: a client
    /// always masks and a server never does. A close frame counts as sent
    /// from here: it will go out before anything else can.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once a close frame has been begun or the
    /// transport failed, [`Error::Protocol`] when a frame is still going out
    /// or the frame breaks [`Frame::verify_outgoing`], and [`Error::TLS`]
    /// when no randomness is available for the mask.
    pub fn begin(&mut self, frame: Frame) -> Result<(), Error> {
        if self.broken || self.sent_close {
            return Err(Error::Closed);
        }

        if self.pending() {
            return Err(Error::Protocol("a frame is still going out".into()));
        }

        frame.verify_outgoing()?;

        let mut frame = frame;
        frame.mask = if self.role.is_client() { Some(Frame::masking_key()?) } else { None };

        self.pending.clear();
        self.written = 0;
        frame.encode_into(&mut self.pending);
        self.unflushed = true;

        if frame.opcode == Opcode::Close {
            self.sent_close = true;
        }

        Ok(())
    }

    /// Writes whatever of the begun frame has not gone out yet, and flushes.
    ///
    /// Cancelling this, or running past the write timeout, loses nothing:
    /// the next call carries on from where this one stopped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the transport failed earlier,
    /// [`Error::Timeout`] when the frame does not go out within the write
    /// timeout, and [`Error::IO`] when the transport fails, after which the
    /// sink refuses everything.
    pub async fn finish(&mut self) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Closed);
        }

        if !self.pending() {
            return Ok(());
        }

        let timeout = self.write_timeout;
        let (sink, pending, written) = (&mut self.sink, &self.pending, &mut self.written);
        let write = std::pin::pin!(async move {
            while *written < pending.len() {
                let count = sink.write(&pending[*written..]).await?;
                if count == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
                }
                *written += count;
            }

            sink.flush().await
        });

        match Timeout::within(timeout, write).await {
            Ok(Ok(())) => {
                self.unflushed = false;
                self.pending.clear();
                self.written = 0;
                crate::versions::common::Buffer::reclaim_octets(&mut self.pending, self.idle_capacity);
                Ok(())
            }
            Ok(Err(failure)) => {
                self.broken = true;
                Err(failure.into())
            }
            Err(elapsed) => Err(elapsed.into()),
        }
    }

    /// Sends one frame, after finishing any frame still going out.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::finish`] and [`FrameSink::begin`].
    pub async fn send(&mut self, frame: Frame) -> Result<(), Error> {
        self.finish().await?;
        self.begin(frame)?;
        self.finish().await
    }

    /// Sends a close frame carrying `payload`, unless one has already been
    /// begun, and returns whether this call began it.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn close_with(&mut self, payload: impl Into<Bytes>) -> Result<bool, Error> {
        self.finish().await?;
        if self.sent_close {
            return Ok(false);
        }

        self.begin(Frame::new(Opcode::Close, payload))?;
        self.finish().await?;
        Ok(true)
    }

    /// Answers a ping with a pong carrying its payload, unless a close frame
    /// has already been begun, after which nothing more is sent.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn pong(&mut self, payload: impl Into<Bytes>) -> Result<(), Error> {
        self.finish().await?;
        if self.sent_close {
            return Ok(());
        }

        self.send(Frame::new(Opcode::Pong, payload)).await
    }

    /// Finishes any frame still going out, then shuts the stream down for
    /// writing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the transport fails, and
    /// [`Error::Timeout`] when it does not shut down within the write
    /// timeout: over TLS that waits on a peer that has stopped reading, which
    /// must not hold the connection open.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        let _ = self.finish().await;
        Timeout::within(self.write_timeout, self.sink.shutdown()).await??;
        Ok(())
    }
}

/// The control frames a receiver owes the peer and has not sent yet.
///
/// A receiver that takes a ping or a close off the wire owes a pong
/// (RFC 6455 §5.5.2) or a close (§5.5.1). It notes the debt here before it
/// waits to send it, so a receive that is cancelled while waiting does not
/// lose it: whoever next sends on the connection pays it first.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Replies {
    pong: Option<Bytes>,
    close: Option<Bytes>,
}

impl Replies {
    /// Nothing owed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Owes a pong for a ping carrying `payload`.
    ///
    /// A later ping replaces an earlier one still unanswered: RFC 6455 §5.5.3
    /// lets an endpoint answer only the most recent.
    pub fn owe_pong(&mut self, payload: Bytes) {
        self.pong = Some(payload);
    }

    /// Owes a close echoing `payload`, unless one is owed already.
    pub fn owe_close(&mut self, payload: Bytes) {
        self.close.get_or_insert(payload);
    }

    /// Whether anything is owed.
    pub fn is_empty(&self) -> bool {
        self.pong.is_none() && self.close.is_none()
    }

    /// The next frame owed — a pong before a close — no longer owed once
    /// taken.
    pub fn take_next(&mut self) -> Option<Frame> {
        if let Some(payload) = self.pong.take() {
            return Some(Frame::new(Opcode::Pong, payload));
        }

        self.close.take().map(|payload| Frame::new(Opcode::Close, payload))
    }
}

/// The half of a WebSocket connection that sends.
///
/// Cloned freely: every clone sends through the same lock, so frames from
/// any number of tasks go out one whole frame at a time and are never
/// interleaved. A [`WebSocketReader`] holds one of its own, which is how it
/// answers pings and echoes a close while another task is sending; what it
/// owes is noted in [`Replies`] first and sent by whoever next holds the
/// lock, ahead of their own frame.
pub struct WebSocketWriter<T> {
    sink: Arc<tokio::sync::Mutex<FrameSink<WriteHalf<T>>>>,
    replies: Arc<std::sync::Mutex<Replies>>,
    close: Arc<CloseState>,
    /// The compressor permessage-deflate agreed on, if it did. Only ever
    /// locked while `sink` is held, so messages are compressed in the order
    /// they go out, which the peer's window depends on.
    deflater: Arc<std::sync::Mutex<Option<MessageDeflater>>>,
    /// The transport's reading half once the [`WebSocketReader`] has been
    /// dropped, for [`WebSocketWriter::drain`].
    source: Arc<std::sync::Mutex<Option<ReadHalf<T>>>>,
    role: Role,
    limits: WebSocketLimits,
}

impl<T> Clone for WebSocketWriter<T> {
    fn clone(&self) -> Self {
        Self {
            sink: Arc::clone(&self.sink),
            replies: Arc::clone(&self.replies),
            close: Arc::clone(&self.close),
            deflater: Arc::clone(&self.deflater),
            source: Arc::clone(&self.source),
            role: self.role,
            limits: self.limits,
        }
    }
}

impl<T> WebSocketWriter<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// The sending half over `half`, masking as `role` requires.
    pub fn new(half: WriteHalf<T>, role: Role, limits: impl Into<WebSocketLimits>) -> Self {
        let limits = limits.into();
        let sink = FrameSink::new(half, role, limits.write_timeout).with_idle_capacity(limits.idle_capacity as usize);

        Self {
            sink: Arc::new(tokio::sync::Mutex::new(sink)),
            replies: Arc::new(std::sync::Mutex::new(Replies::new())),
            close: Arc::new(CloseState::new()),
            deflater: Arc::new(std::sync::Mutex::new(None)),
            source: Arc::new(std::sync::Mutex::new(None)),
            role,
            limits,
        }
    }

    /// Compresses the data messages sent through every clone of this writer
    /// as `deflate` agreed, or stops compressing them (`None`).
    ///
    /// What [`WebSocketConnection::with_deflate`] sets up; a reader that is
    /// to decompress what the peer sends needs telling too.
    pub fn set_deflate(&self, deflate: Option<&Deflate>) {
        *self.deflater() = deflate.map(MessageDeflater::agreed);
    }

    /// The compressor, held for as long as it takes to compress a message.
    fn deflater(&self) -> std::sync::MutexGuard<'_, Option<MessageDeflater>> {
        // A panic while compressing leaves the compressor's window out of
        // step with the peer's; the connection is unusable either way.
        self.deflater.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether data messages are compressed (permessage-deflate).
    pub fn compresses(&self) -> bool {
        self.deflater().is_some()
    }

    /// Which end of the connection this is, which decides masking.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The limits this connection holds itself to.
    pub fn limits(&self) -> WebSocketLimits {
        self.limits
    }

    /// Which close frames have crossed the connection so far.
    pub fn close_state(&self) -> &CloseState {
        &self.close
    }

    /// Whether the closing handshake has begun, from either end.
    pub fn closing(&self) -> bool {
        self.close.closing()
    }

    /// The control frames owed the peer, held only for as long as it takes
    /// to read or change them.
    pub fn replies(&self) -> std::sync::MutexGuard<'_, Replies> {
        // A panic while holding this lock leaves the replies as they were;
        // nothing in them can be half-changed.
        self.replies.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Owes the peer a pong for a ping carrying `payload`, to be sent by
    /// [`WebSocketWriter::flush_replies`] or ahead of the next frame.
    pub fn owe_pong(&self, payload: impl Into<Bytes>) {
        self.replies().owe_pong(payload.into());
    }

    /// Owes the peer a close echoing `payload`, sent as
    /// [`WebSocketWriter::owe_pong`] says, unless this end's own close goes
    /// out first.
    pub fn owe_close(&self, payload: impl Into<Bytes>) {
        self.replies().owe_close(payload.into());
    }

    /// Whether a control frame is owed the peer.
    pub fn owes(&self) -> bool {
        !self.replies().is_empty()
    }

    /// Finishes any frame still going out, then sends what is owed, with the
    /// sink locked by the caller.
    ///
    /// Each owed frame is taken only as it is begun, so a call cancelled
    /// part-way loses none: what was begun is finished by the next holder of
    /// the sink, and what was not is still owed.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::finish`].
    pub async fn settle(&self, sink: &mut FrameSink<WriteHalf<T>>) -> Result<(), Error> {
        loop {
            sink.finish().await?;

            let Some(frame) = self.replies().take_next() else {
                return Ok(());
            };

            if sink.sent_close() {
                continue;
            }

            sink.begin(frame)?;
            if sink.sent_close() {
                self.close.mark_sent();
            }
        }
    }

    /// Sends what is owed the peer, after any frame still going out.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::finish`].
    pub async fn flush_replies(&self) -> Result<(), Error> {
        let mut sink = self.sink.lock().await;
        let settled = self.settle(&mut sink).await;
        drop(sink);

        self.settle_left_over().await;
        settled
    }

    /// Sends what is owed the peer if nobody is sending, and otherwise leaves
    /// it to whoever is: every holder of the sink sends what is owed when it
    /// is done with it ([`WebSocketWriter::settle_left_over`]).
    ///
    /// What a receiver uses, so that it never waits behind a send that is
    /// stuck on a peer not reading — the receiving side would otherwise stop
    /// draining the very transport that send is waiting on.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::finish`].
    pub async fn try_flush_replies(&self) -> Result<(), Error> {
        let Ok(mut sink) = self.sink.try_lock() else {
            return Ok(());
        };

        let settled = self.settle(&mut sink).await;
        drop(sink);

        self.settle_left_over().await;
        settled
    }

    /// Sends what was owed while the sink was held, once it has been let go.
    ///
    /// Called by every holder after releasing the sink, so a reply a
    /// receiver owed while it could not take the sink is not left behind.
    /// When the sink has been taken again meanwhile, its new holder does
    /// this in turn. Failures are swallowed: they belong to the reply, not
    /// to the call that happens to send it.
    pub async fn settle_left_over(&self) {
        if !self.owes() {
            return;
        }

        if let Ok(mut sink) = self.sink.try_lock() {
            let _ = self.settle(&mut sink).await;
        }
    }

    /// Sends one frame, after any frame already going out and anything owed.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn send(&self, frame: Frame) -> Result<(), Error> {
        self.send_with(frame, false).await
    }

    /// Sends one frame, compressed with permessage-deflate when `compress`
    /// is set, the frame is a whole text or binary message, and the
    /// extension was agreed on; otherwise as it is (RFC 7692 §6 lets any
    /// message go uncompressed).
    ///
    /// A frame's reserved bits are the extensions' to set, so a frame that
    /// comes with any set is refused.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a frame with a reserved bit set, and
    /// otherwise as [`FrameSink::send`]; [`Error::Protocol`] for a text
    /// message to be compressed that is not UTF-8.
    pub async fn send_with(&self, frame: Frame, compress: bool) -> Result<(), Error> {
        if frame.reserved != 0 {
            return Err(Error::Invalid("a frame's reserved bits are set by the extensions negotiated".into()));
        }

        let compress = compress && frame.fin && matches!(frame.opcode, Opcode::Text | Opcode::Binary);
        let mut sink = self.sink.lock().await;

        // Compressed only once the sink is held and clear, and begun with no
        // wait in between: what is compressed goes out next, in order.
        let sent = match self.settle(&mut sink).await {
            Ok(()) if compress && self.compresses() => match self.compress(frame) {
                Ok(frame) => match sink.begin(frame) {
                    Ok(()) => sink.finish().await,
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            },
            Ok(()) => sink.send(frame).await,
            Err(error) => Err(error),
        };

        if sink.sent_close() {
            self.close.mark_sent();
        }
        drop(sink);

        self.settle_left_over().await;
        sent
    }

    /// Sends a whole message as one unfragmented frame.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn send_message(&self, opcode: Opcode, payload: impl Into<Bytes>) -> Result<(), Error> {
        self.send_with(Frame::new(opcode, payload), true).await
    }

    /// A whole data message as its compressed frame (RFC 7692 §7.2.1), with
    /// `RSV1` set. Checked before it is compressed, since the compressed
    /// payload cannot be.
    ///
    /// # Errors
    ///
    /// As [`Frame::verify_outgoing`] and [`MessageDeflater::compress`];
    /// [`Error::Invalid`] when no compression was agreed.
    fn compress(&self, frame: Frame) -> Result<Frame, Error> {
        frame.verify_outgoing()?;

        let mut deflater = self.deflater();
        let Some(deflater) = deflater.as_mut() else {
            return Err(Error::Invalid("no compression was agreed".into()));
        };

        let payload = deflater.compress(&frame.payload)?;
        Ok(Frame { reserved: deflate::COMPRESSED, payload: payload.into(), ..frame })
    }

    /// Sends one whole message, text or binary.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn write(&self, message: impl Into<WebSocketMessage>) -> Result<(), Error> {
        let message = message.into();
        self.send_message(message.opcode(), message.into_bytes()).await
    }

    /// Sends a close frame carrying `payload` unless one has already been
    /// begun — this end's own, or the echo of the peer's — and returns
    /// whether this call began it.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn close_with(&self, payload: impl Into<Bytes>) -> Result<bool, Error> {
        let mut sink = self.sink.lock().await;

        let sent = match self.settle(&mut sink).await {
            Ok(()) => sink.close_with(payload).await,
            Err(error) => Err(error),
        };

        if sink.sent_close() {
            self.close.mark_sent();
        }
        drop(sink);

        self.settle_left_over().await;
        sent
    }

    /// Begins the closing handshake, unless this end already has, and returns
    /// whether this call sent the close frame.
    ///
    /// Only the sending half of it: the peer's answer arrives through the
    /// [`WebSocketReader`], whose [`WebSocketReader::receive_message`]
    /// returns it, or whose [`WebSocketReader::linger`] waits for it. The
    /// reason is cut to what fits, per [`Frame::close_reason`].
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn send_close(&self, code: CloseCode, reason: &str) -> Result<bool, Error> {
        self.close_with(Frame::close_payload(code, reason)).await
    }

    /// Answers a ping, unless a close frame has already gone out.
    ///
    /// The pong is owed first, so it is not lost if this is cancelled.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn pong(&self, payload: impl Into<Bytes>) -> Result<(), Error> {
        self.owe_pong(payload);
        self.flush_replies().await
    }

    /// Shuts the transport down for writing, once, swallowing any failure:
    /// there is nothing left to report it to.
    ///
    /// What is still going out or owed is sent first. Noted in
    /// [`CloseState::shut_down`], after which closing again does nothing.
    pub async fn shutdown(&self) {
        let mut sink = self.sink.lock().await;
        if self.close.shut_down() {
            return;
        }

        let _ = self.settle(&mut sink).await;
        if sink.sent_close() {
            self.close.mark_sent();
        }

        let _ = sink.shutdown().await;
        self.close.mark_shut_down();
    }

    /// Reads and discards what the peer still sends until it ends the
    /// transport, for at most [`WebSocketLimits::websocket_linger_timeout`]:
    /// the last step of a clean close, after [`WebSocketWriter::shutdown`]
    /// (RFC 6455 §7.1.1, which has an endpoint receive until the peer has
    /// closed, "discarding any trailing bytes").
    ///
    /// Without it, a TCP socket let go of with frames unread is reset, and
    /// the reset may take with it the last messages this end sent. Does
    /// nothing while the [`WebSocketReader`] is still held: reading is its
    /// business then.
    pub async fn drain(&self) {
        let source = Lock::on(&self.source).take();

        if let Some(mut source) = source {
            Box::pin(Linger::drain(&mut source, self.limits.linger().as_secs_f64())).await;
        }
    }
}

/// The half of a WebSocket connection that receives.
///
/// Answers pings and echoes a close through a [`WebSocketWriter`] of its
/// own, so it keeps the protocol going while another task holds the other
/// half and sends.
///
/// When the peer breaks the protocol, the connection is failed as
/// RFC 6455 §7.1.7 describes, before the error is returned: a close frame
/// goes out with the code that names the fault — 1002 for broken framing,
/// 1007 for text that is not UTF-8, 1009 for a message past the limits — and
/// the transport is shut down for writing. A close the caller makes
/// afterwards does nothing.
pub struct WebSocketReader<T> {
    /// The transport's reading half, held until this is dropped.
    source: Option<ReadHalf<T>>,
    writer: WebSocketWriter<T>,
    id: ConnectionID,
    limits: WebSocketLimits,
    buffer: Buffer,
    /// The message being reassembled: its opcode, the payload so far, and
    /// how many frames it has taken.
    fragments: Option<(Opcode, BytesMut, usize)>,
    /// The text message being received, checked as far as it has come.
    text: Option<UTF8Validator>,
    /// How much of the payload of the frame at the front of the buffer has
    /// already been checked, while that frame is still arriving.
    checked: usize,
    /// Room for unmasking part of a payload to check it.
    scratch: Vec<u8>,
    /// The decompressor permessage-deflate agreed on, if it did.
    inflater: Option<MessageInflater>,
    /// Whether the data message being received is compressed, and how
    /// much of it has been decompressed so far.
    inflating: Option<u64>,
}

/// Leaves the transport's reading half to the writers, one of which may still
/// have to drain it; see [`WebSocketWriter::drain`]. It goes with the last of
/// them.
impl<T> Drop for WebSocketReader<T> {
    fn drop(&mut self) {
        *Lock::on(&self.writer.source) = self.source.take();
    }
}

impl<T> WebSocketReader<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// The receiving half over `half`, answering through `writer`.
    ///
    /// `buffer` holds whatever was already read from the transport, which is
    /// what an HTTP/1.1 upgrade leaves: what the peer sent immediately after
    /// the handshake.
    pub fn resume(half: ReadHalf<T>, writer: WebSocketWriter<T>, id: ConnectionID, buffer: Buffer) -> Self {
        let limits = writer.limits();

        let mut buffer = buffer;
        buffer.set_chunk_size(limits.read_chunk_size as usize);

        Self { source: Some(half), writer, id, limits, buffer, fragments: None, text: None, checked: 0, scratch: Vec::new(), inflater: None, inflating: None }
    }

    /// Decompresses the data messages received as `deflate` agreed, or
    /// takes them as they come (`None`), after which a frame with `RSV1`
    /// set is refused.
    pub fn set_deflate(&mut self, deflate: Option<&Deflate>) {
        self.inflater = deflate.map(MessageInflater::agreed);
        self.inflating = None;
    }

    /// The reserved bits the agreed extensions define, which frames may
    /// carry.
    pub fn extensions(&self) -> u8 {
        if self.inflater.is_some() { deflate::COMPRESSED } else { 0 }
    }

    /// Undoes permessage-deflate on a data frame of a compressed message,
    /// and notes where the message stands: a first frame with `RSV1` begins
    /// one, and its last frame ends it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for `RSV1` on a control frame or a
    /// continuation (RFC 7692 §6) and for data that does not decompress,
    /// and [`Error::Limit`] once the message decompresses past
    /// [`WebSocketLimits::max_message_size`].
    pub fn inflate(&mut self, frame: &mut Frame) -> Result<(), Error> {
        if frame.reserved & deflate::COMPRESSED != 0 {
            if frame.opcode.control() || frame.opcode == Opcode::Continuation {
                return Err(Error::Protocol("RSV1 is set on a control frame or a continuation (RFC 7692 §6)".into()));
            }
            self.inflating = Some(0);
        } else if matches!(frame.opcode, Opcode::Text | Opcode::Binary) {
            self.inflating = None;
        }

        let (Some(inflated), Some(inflater)) = (self.inflating, self.inflater.as_mut()) else {
            return Ok(());
        };
        if frame.opcode.control() {
            return Ok(());
        }

        let room = self.limits.max_message_size.saturating_sub(inflated);
        let payload = inflater.inflate(&frame.payload, frame.fin, room)?;

        self.inflating = (!frame.fin).then_some(inflated + payload.len() as u64);
        frame.payload = payload.into();
        frame.reserved &= !deflate::COMPRESSED;
        Ok(())
    }

    /// Which end of the connection this is, which decides masking.
    pub fn role(&self) -> Role {
        self.writer.role()
    }

    /// The identifier of the connection this came from.
    pub fn id(&self) -> ConnectionID {
        self.id.clone()
    }

    /// The limits this connection holds itself to.
    pub fn limits(&self) -> WebSocketLimits {
        self.limits
    }

    /// Whether the closing handshake has begun, from either end.
    pub fn closing(&self) -> bool {
        self.writer.closing()
    }

    /// The writer this answers through, which sends for the same connection.
    pub fn writer(&self) -> &WebSocketWriter<T> {
        &self.writer
    }

    /// Fails the connection (RFC 6455 §7.1.7) and hands `error` back.
    ///
    /// Sends a close frame carrying `code` unless one has gone out already,
    /// then shuts the transport down for writing without waiting for the
    /// peer's answer: a peer that broke the protocol is not trusted to give
    /// one. Failures along the way are swallowed, since `error` is what the
    /// caller needs to hear about.
    pub async fn fail(&mut self, code: CloseCode, error: Error) -> Error {
        let _ = self.writer.send_close(code, "").await;
        self.writer.shutdown().await;
        error
    }

    /// Whether a data frame with `opcode` carries text to be checked: it
    /// begins a text message, or continues one.
    pub fn carries_text(&self, opcode: Opcode) -> bool {
        opcode == Opcode::Text || (opcode == Opcode::Continuation && self.text.is_some())
    }

    /// Checks the next octets of text in a frame of `opcode`, `from` octets
    /// into its payload, carrying the check over from one frame of a
    /// message to the next. `ends` says that these octets end the message,
    /// so that text may not stop part way through a character.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for octets that are not UTF-8.
    pub fn check_text(&mut self, opcode: Opcode, from: usize, octets: &[u8], ends: bool) -> Result<(), Error> {
        if opcode == Opcode::Text && from == 0 {
            self.text = Some(UTF8Validator::new());
        }

        let mut validator = self.text.take().unwrap_or_default();
        let fed = validator.feed(octets);
        if !ends {
            self.text = Some(validator);
            return fed;
        }

        fed.and_then(|()| validator.finish())
    }

    /// Receives one frame, without reassembling or answering anything.
    ///
    /// Text is checked as it arrives, octet by octet, across the frames of a
    /// message and within a frame still coming in, so text that stops being
    /// UTF-8 fails the connection at once (RFC 6455 §8.1) rather than once
    /// the message is whole. A close frame is noted in
    /// [`CloseState::received`], so a close waiting for one knows it has
    /// come.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the frame is malformed, masked the
    /// wrong way round for the peer's role, or carries text that is not
    /// UTF-8, [`Error::Limit`] when it grows past
    /// [`WebSocketLimits::max_message_size`], each after failing the
    /// connection with [`WebSocketReader::fail`]; and [`Error::Closed`] when
    /// the transport ends mid-frame. Otherwise as [`Buffer::fill`].
    pub async fn receive(&mut self) -> Result<Frame, Error> {
        loop {
            let extensions = self.extensions();
            let frame = match Frame::take_with(self.buffer.as_bytes_mut(), extensions) {
                Ok(frame) => frame,
                Err(error) => return Err(self.fail(CloseCode::ProtocolError, error).await),
            };

            if let Some(mut frame) = frame {
                let checked = std::mem::take(&mut self.checked);

                if self.role().is_client() == frame.mask.is_some() {
                    let error = Error::Protocol(match frame.mask {
                        Some(_) => "a masked frame arrived from a server".into(),
                        None => "an unmasked frame arrived from a client".into(),
                    });
                    return Err(self.fail(CloseCode::ProtocolError, error).await);
                }

                if let Err(error) = self.inflate(&mut frame) {
                    let code = match error {
                        Error::Limit(_) => CloseCode::MessageTooBig,
                        _ => CloseCode::ProtocolError,
                    };
                    return Err(self.fail(code, error).await);
                }

                if self.carries_text(frame.opcode)
                    && let Err(error) = self.check_text(frame.opcode, checked, &frame.payload[checked..], frame.fin)
                {
                    return Err(self.fail(CloseCode::InvalidPayload, error).await);
                }

                if frame.opcode == Opcode::Close {
                    self.writer.close_state().mark_received();
                }

                return Ok(frame);
            }

            // Text in a frame still arriving is checked as far as it has
            // come, so the connection fails at the octet that broke it.
            // Compressed text is checked once decompressed, frame by frame.
            if let Ok(Some(head)) = FrameHead::peek_with(self.buffer.as_slice(), self.extensions())
                && head.reserved == 0
                && self.inflating.is_none()
                && self.carries_text(head.opcode)
            {
                let arrived = self.buffer.len().saturating_sub(head.start).min(head.length);
                if arrived > self.checked {
                    let mut octets = std::mem::take(&mut self.scratch);
                    octets.clear();
                    octets.extend_from_slice(&self.buffer.as_slice()[head.start + self.checked..head.start + arrived]);
                    if let Some(mask) = head.mask {
                        Frame::apply_mask_at(mask, self.checked, &mut octets);
                    }

                    let fed = self.check_text(head.opcode, self.checked, &octets, false);
                    self.scratch = octets;
                    self.checked = arrived;

                    if let Err(error) = fed {
                        return Err(self.fail(CloseCode::InvalidPayload, error).await);
                    }
                }
            }

            // Only a continuation adds to the message being reassembled; a
            // control frame between fragments stands on its own.
            let continuing = self.buffer.as_slice().first().is_some_and(|first| first & 0x0f == Opcode::Continuation.code());
            let pending = match (&self.fragments, continuing) {
                (Some((_, pending, _)), true) => pending.len() as u64,
                _ => 0,
            };
            // The limit is on the payload alone (RFC 6455 §5.2 lengths count
            // no header octets). What is buffered here is one frame not yet
            // whole — a complete one was taken above — so its declared length
            // bounds it, and until that length has arrived it is a header of
            // at most fourteen octets.
            let declared = FrameHead::declared_length(self.buffer.as_slice()).unwrap_or(0);

            if pending.saturating_add(declared) > self.limits.max_message_size {
                let error = Error::Limit(format!("frame exceeds {} octets", self.limits.max_message_size));
                return Err(self.fail(CloseCode::MessageTooBig, error).await);
            }

            let source = self.source.as_mut().ok_or(Error::Closed)?;
            if !self.buffer.fill(source, self.limits.read_timeout).await? {
                return Err(Error::Closed);
            }
        }
    }

    /// Receives one whole message, reassembling fragments.
    ///
    /// Control frames are dealt with along the way: a ping is answered with a
    /// pong, and a close is echoed back — unless this end sent one first, in
    /// which case it is the answer to it — and then returned as
    /// `(Opcode::Close, payload)` so the caller knows the connection is
    /// finishing.
    ///
    /// The answers are owed ([`Replies`]) before they are sent, and sent
    /// only when no other task is sending — otherwise that task sends them
    /// as soon as its own frame is out — so a receive never waits behind a
    /// stuck send. Cancelling this while it sends one loses nothing: whoever
    /// next sends on the connection finishes or sends it first, as does the
    /// next call to this. A receive that does send one may wait up to the
    /// write timeout for the peer to take a frame still going out. A failure
    /// to send one is not this call's to report; the close is still
    /// returned, and receiving carries on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the message goes past
    /// [`WebSocketLimits::max_message_size`] or spans more than
    /// [`WebSocketLimits::websocket_max_fragments`] frames, and [`Error::Protocol`]
    /// when fragmentation is misused — a new message beginning inside one, or
    /// a continuation beginning one — or a close frame's payload breaks
    /// [`Frame::verify_close`]; each after failing the connection with
    /// [`WebSocketReader::fail`], with 1009, 1002, or — for a close reason
    /// that is not UTF-8 — 1007. Otherwise as [`WebSocketReader::receive`]
    /// and [`FrameSink::send`].
    pub async fn receive_message(&mut self) -> Result<(Opcode, Bytes), Error> {
        // A reply an earlier, cancelled call owed and did not get to send.
        if self.writer.owes() {
            let _ = self.writer.try_flush_replies().await;
        }

        loop {
            let frame = self.receive().await?;

            if frame.opcode.control() {
                match frame.opcode {
                    Opcode::Close => {
                        if let Err((code, error)) = Frame::verify_close(&frame.payload) {
                            return Err(self.fail(code, error).await);
                        }

                        // Owed before it is sent, so a cancelled receive
                        // does not lose it; a failed echo does not hide the
                        // close from the caller either.
                        self.writer.owe_close(frame.payload.clone());
                        let _ = self.writer.try_flush_replies().await;
                        return Ok((Opcode::Close, frame.payload));
                    }

                    // A pong that cannot go out — the transport failed, or a
                    // send of this end's is stuck — is no reason to stop
                    // receiving; it stays owed or is dropped with the stream.
                    Opcode::Ping => {
                        self.writer.owe_pong(frame.payload);
                        let _ = self.writer.try_flush_replies().await;
                    }

                    _ => {}
                }

                continue;
            }

            let pending = self.fragments.as_ref().map_or(0, |(_, pending, _)| pending.len());
            if pending.saturating_add(frame.payload.len()) as u64 > self.limits.max_message_size {
                let error = Error::Limit(format!("message exceeds {} octets", self.limits.max_message_size));
                return Err(self.fail(CloseCode::MessageTooBig, error).await);
            }

            // Text was checked to be UTF-8 by `receive`, frame by frame.
            let (opcode, payload, count) = match (self.fragments.take(), frame.opcode) {
                (Some((opcode, mut payload, count)), Opcode::Continuation) => {
                    payload.extend_from_slice(&frame.payload);
                    (opcode, payload, count + 1)
                }

                (Some(_), _) => {
                    let error = Error::Protocol("a new message began before the last one ended".into());
                    return Err(self.fail(CloseCode::ProtocolError, error).await);
                }

                (None, Opcode::Continuation) => {
                    let error = Error::Protocol("a continuation frame began a message".into());
                    return Err(self.fail(CloseCode::ProtocolError, error).await);
                }

                (None, opcode) if frame.fin => return Ok((opcode, frame.payload)),

                (None, opcode) => (opcode, BytesMut::from(&frame.payload[..]), 1),
            };

            if count > self.limits.websocket_max_fragments as usize {
                let error = Error::Limit(format!("message spans more than {} frames", self.limits.websocket_max_fragments));
                return Err(self.fail(CloseCode::MessageTooBig, error).await);
            }

            if frame.fin {
                return Ok((opcode, payload.freeze()));
            }

            self.fragments = Some((opcode, payload, count));
        }
    }

    /// Receives the next whole message, or `None` once the connection has
    /// closed.
    ///
    /// Pings are answered and a close is echoed along the way, as
    /// [`WebSocketReader::receive_message`] does; a close, from either end,
    /// and a connection that is already gone both read as `None`.
    ///
    /// # Errors
    ///
    /// As [`WebSocketReader::receive_message`], but for [`Error::Closed`],
    /// which reads as `None`.
    pub async fn read(&mut self) -> Result<Option<WebSocketMessage>, Error> {
        loop {
            let (opcode, payload) = match self.receive_message().await {
                Ok(received) => received,
                Err(Error::Closed) => return Ok(None),
                Err(error) => return Err(error),
            };

            if opcode == Opcode::Close {
                return Ok(None);
            }

            if let Some(message) = WebSocketMessage::from_frame(opcode, payload)? {
                return Ok(Some(message));
            }
        }
    }

    /// Checks a close frame's payload, as [`Frame::verify_close`].
    ///
    /// # Errors
    ///
    /// As [`Frame::verify_close`].
    pub fn verify_close(&self, payload: &[u8]) -> Result<(), (CloseCode, Error)> {
        Frame::verify_close(payload)
    }

    /// Waits, for up to [`WebSocketLimits::websocket_linger_timeout`], for the
    /// peer's close frame, discarding whatever arrives before it.
    ///
    /// Returns at once when it has already arrived. Failures end the wait:
    /// a transport that broke will not deliver it either.
    pub async fn linger(&mut self) {
        let _ = tokio::time::timeout(self.limits.linger(), async {
            while !self.writer.close_state().received() {
                if self.receive().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }

    /// Closes the connection, running the closing handshake.
    ///
    /// Sends a close frame unless one has gone out, then waits with
    /// [`WebSocketReader::linger`] for the peer's, so both ends agree the
    /// exchange ended rather than the transport simply vanishing. The reason
    /// is cut to what fits, per [`Frame::close_reason`].
    ///
    /// The transport is shut down either way, and failures are swallowed:
    /// there is nothing left to report them to. Once it has been shut down —
    /// by an earlier close, or by [`WebSocketReader::fail`] when the peer
    /// broke the protocol — this does nothing.
    pub async fn close(&mut self, code: CloseCode, reason: &str) {
        if self.writer.close_state().shut_down() {
            return;
        }

        if self.writer.send_close(code, reason).await.is_ok() {
            self.linger().await;
        }

        self.writer.shutdown().await;
    }
}

/// A WebSocket connection.
///
/// Generic over its transport, because the three HTTP versions leave it
/// running over three different things — a bare transport, an HTTP/2 tunnel,
/// or an HTTP/3 stream — and the protocol above them is the same.
///
/// Work in messages with [`WebSocketConnection::receive_message`], which
/// reassembles fragments and answers pings on its own, or in frames with
/// [`WebSocketConnection::receive`] where that control is wanted.
///
/// One task drives both directions here. To send from one task while another
/// waits to receive, [`WebSocketConnection::split`] it into a
/// [`WebSocketReader`] and a [`WebSocketWriter`].
pub struct WebSocketConnection<T = Box<dyn Transport>> {
    reader: WebSocketReader<T>,
    writer: WebSocketWriter<T>,
    subprotocol: Option<std::borrow::Cow<'static, str>>,
    deflate: Option<Deflate>,
}

impl<T> WebSocketConnection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// A connection over a transport nothing has been read from yet.
    pub fn new(transport: T, role: Role, id: ConnectionID, limits: impl Into<WebSocketLimits>) -> Self {
        Self::resume(transport, role, id, limits, Buffer::new())
    }

    /// A connection over a transport that has already been read from.
    ///
    /// This is what an HTTP/1.1 upgrade needs: whatever the peer sent
    /// immediately after the handshake is already buffered.
    pub fn resume(transport: T, role: Role, id: ConnectionID, limits: impl Into<WebSocketLimits>, buffer: Buffer) -> Self {
        let (read, write) = tokio::io::split(transport);

        let writer = WebSocketWriter::new(write, role, limits);
        let reader = WebSocketReader::resume(read, writer.clone(), id, buffer);

        Self { reader, writer, subprotocol: None, deflate: None }
    }

    /// Records the subprotocol the handshake settled on.
    pub fn with_subprotocol(mut self, subprotocol: Option<impl Into<std::borrow::Cow<'static, str>>>) -> Self {
        self.subprotocol = subprotocol.map(Into::into);
        self
    }

    /// Compresses and decompresses messages as the handshake's
    /// permessage-deflate agreed (RFC 7692), or not at all (`None`).
    pub fn with_deflate(mut self, deflate: Option<Deflate>) -> Self {
        self.writer.set_deflate(deflate.as_ref());
        self.reader.set_deflate(deflate.as_ref());
        self.deflate = deflate;
        self
    }

    /// What the handshake's permessage-deflate agreed, or `None` when
    /// messages go uncompressed; see [`WebSocketLimits::websocket_deflate`].
    pub fn deflate(&self) -> Option<&Deflate> {
        self.deflate.as_ref()
    }

    /// The subprotocol the handshake settled on, or `None` when it settled on
    /// none; see [`WebSocketLimits::subprotocols`] and
    /// [`WebSocketOptions::protocols`].
    pub fn subprotocol(&self) -> Option<&str> {
        self.subprotocol.as_deref()
    }

    /// The sending half, shared with this connection: a clone of it can still
    /// close the socket after the connection itself has been handed away.
    pub fn writer(&self) -> &WebSocketWriter<T> {
        &self.writer
    }

    /// Splits the connection into a half that receives and a half that
    /// sends, each usable from its own task.
    ///
    /// The reader keeps answering pings and echoing a close through a writer
    /// of its own, which shares the lock of the one handed back, so frames
    /// never interleave.
    pub fn split(self) -> (WebSocketReader<T>, WebSocketWriter<T>) {
        (self.reader, self.writer)
    }

    /// Which end of the connection this is, which decides masking.
    pub fn role(&self) -> Role {
        self.writer.role()
    }

    /// The identifier of the connection this came from.
    pub fn id(&self) -> ConnectionID {
        self.reader.id()
    }

    /// The limits this connection holds itself to.
    pub fn limits(&self) -> WebSocketLimits {
        self.writer.limits()
    }

    /// Whether the closing handshake has begun, from either end.
    pub fn closing(&self) -> bool {
        self.writer.closing()
    }

    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn send(&mut self, frame: Frame) -> Result<(), Error> {
        self.writer.send(frame).await
    }

    /// Receives one frame, without reassembling or answering anything.
    ///
    /// # Errors
    ///
    /// As [`WebSocketReader::receive`].
    pub async fn receive(&mut self) -> Result<Frame, Error> {
        self.reader.receive().await
    }

    /// Sends a whole message as one unfragmented frame.
    ///
    /// # Errors
    ///
    /// As [`FrameSink::send`].
    pub async fn send_message(&mut self, opcode: Opcode, payload: impl Into<Bytes>) -> Result<(), Error> {
        self.writer.send_message(opcode, payload).await
    }

    /// Receives one whole message, reassembling fragments.
    ///
    /// # Errors
    ///
    /// As [`WebSocketReader::receive_message`].
    pub async fn receive_message(&mut self) -> Result<(Opcode, Bytes), Error> {
        self.reader.receive_message().await
    }

    /// Receives the next whole message, or `None` once the connection has
    /// closed; see [`WebSocketReader::read`].
    ///
    /// ```no_run
    /// # async fn echo(mut websocket: soyokaze::WebSocketConnection) -> Result<(), soyokaze::Error> {
    /// while let Some(message) = websocket.read().await? {
    ///     websocket.write(message).await?;
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`WebSocketReader::read`].
    pub async fn read(&mut self) -> Result<Option<WebSocketMessage>, Error> {
        self.reader.read().await
    }

    /// Sends one whole message, text or binary; see [`WebSocketWriter::write`].
    ///
    /// # Errors
    ///
    /// As [`WebSocketWriter::write`].
    pub async fn write(&mut self, message: impl Into<WebSocketMessage>) -> Result<(), Error> {
        self.writer.write(message).await
    }

    /// Checks a close frame's payload, as [`Frame::verify_close`].
    ///
    /// # Errors
    ///
    /// As [`Frame::verify_close`].
    pub fn verify_close(&self, payload: &[u8]) -> Result<(), (CloseCode, Error)> {
        Frame::verify_close(payload)
    }

    /// As much of a close reason as fits alongside its code, as
    /// [`Frame::close_reason`].
    pub fn reason(reason: &str) -> &str {
        Frame::close_reason(reason)
    }

    /// Closes the connection, running the closing handshake, as
    /// [`WebSocketReader::close`].
    pub async fn close(&mut self, code: CloseCode, reason: &str) {
        self.reader.close(code, reason).await;
    }
}
