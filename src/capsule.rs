//! The Capsule Protocol (RFC 9297 §3).
//!
//! Once an exchange that opened a tunnel agrees to it, everything the stream
//! carries is a sequence of capsules: a type, a length and a value, each
//! length a variable-length integer. [`Capsule`] is one of them, and
//! [`CapsuleReader`] takes them off a stream as its octets arrive, holding
//! no more than one capsule's worth. [`CapsuleProtocol`] reads and writes
//! the `Capsule-Protocol` header field that says the stream is used this
//! way, and checks that a message may start the protocol at all.
//!
//! Nothing here knows any particular capsule beyond its type: the DATAGRAM
//! capsule (type 0) carries an HTTP Datagram, which
//! [`crate::datagram::HTTPDatagrams`] sends and receives.

use bytes::{Buf, Bytes, BytesMut};

use crate::codecs::structured::{BareItem, Item};
use crate::codecs::varint::Varint;
use crate::errors::Error;
use crate::types::{Headers, Message};

/// One capsule (RFC 9297 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    /// The capsule type.
    pub kind: u64,
    /// The capsule value.
    pub value: Bytes,
}

impl Capsule {
    /// `DATAGRAM`: the value is an HTTP Datagram's payload (RFC 9297 §3.5).
    pub const DATAGRAM: u64 = 0x00;

    /// A DATAGRAM capsule carrying `payload`.
    pub fn datagram(payload: Bytes) -> Self {
        Self { kind: Self::DATAGRAM, value: payload }
    }

    /// How many octets the capsule takes on the wire.
    pub fn len(&self) -> usize {
        Varint::len(self.kind) + Varint::len(self.value.len() as u64) + self.value.len()
    }

    /// Whether the capsule carries an empty value. A capsule is never empty
    /// on the wire: its type and length always take an octet each.
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Appends the capsule.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the type or the length is past what a
    /// variable-length integer holds.
    pub fn encode_into(&self, out: &mut BytesMut) -> Result<(), Error> {
        let length = self.value.len() as u64;
        if self.kind > Varint::MAXIMUM || length > Varint::MAXIMUM {
            return Err(Error::Invalid("a capsule type or length is past 2^62 - 1".into()));
        }

        out.reserve(self.len());
        Varint::encode(out, self.kind);
        Varint::encode(out, length);
        out.extend_from_slice(&self.value);
        Ok(())
    }

    /// The capsule as its own buffer.
    ///
    /// # Errors
    ///
    /// As [`Capsule::encode_into`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = BytesMut::with_capacity(self.len());
        self.encode_into(&mut out)?;
        Ok(out.to_vec())
    }
}

/// Takes capsules off a stream as its octets arrive.
///
/// Holds the octets of at most one capsule, up to the ceiling it was made
/// with: a capsule's value is acted on whole, so one longer than that is
/// reported and then skipped as it arrives, rather than buffered.
#[derive(Debug)]
pub struct CapsuleReader {
    buffer: BytesMut,
    max_capsule_size: u64,
    /// How many octets of a capsule too long to hold are still to arrive.
    skipping: u64,
}

impl CapsuleReader {
    /// A reader that refuses a capsule longer than `max_capsule_size`
    /// octets, its type and length included.
    pub fn new(max_capsule_size: u64) -> Self {
        Self { buffer: BytesMut::new(), max_capsule_size, skipping: 0 }
    }

    /// Takes in octets from the stream.
    pub fn feed(&mut self, octets: &[u8]) {
        let skipped = usize::try_from(self.skipping).unwrap_or(usize::MAX).min(octets.len());
        self.skipping -= skipped as u64;
        self.buffer.extend_from_slice(&octets[skipped..]);
    }

    /// How many octets are held that make up no whole capsule yet.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// The next whole capsule, or `None` until one has arrived.
    ///
    /// Capsules of every type come back, so a caller that knows a type acts
    /// on it and one that does not drops it, as RFC 9297 §3.2 requires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`], once, for a capsule longer than the ceiling,
    /// as soon as its length has arrived. The reader stays usable: its value
    /// is dropped without being buffered, and the next call reads on past it,
    /// which is what RFC 9297 §3.2 requires for a type the caller does not
    /// know, and §3.5 advises for a DATAGRAM too long to use.
    pub fn next_capsule(&mut self) -> Result<Option<Capsule>, Error> {
        let (type_len, kind) = Varint::decode(&self.buffer);
        if type_len == 0 {
            return Ok(None);
        }

        let (length_len, length) = Varint::decode(&self.buffer[type_len..]);
        if length_len == 0 {
            return Ok(None);
        }

        let header = (type_len + length_len) as u64;
        let total = header.saturating_add(length);
        if total > self.max_capsule_size {
            self.buffer.advance(header as usize);
            let arrived = usize::try_from(length).unwrap_or(usize::MAX).min(self.buffer.len());
            self.buffer.advance(arrived);
            self.skipping = length - arrived as u64;
            return Err(Error::Limit(format!("a capsule of {total} octets is longer than {}", self.max_capsule_size)));
        }

        if (self.buffer.len() as u64) < total {
            return Ok(None);
        }

        self.buffer.advance(header as usize);
        let value = self.buffer.split_to(length as usize).freeze();
        Ok(Some(Capsule { kind, value }))
    }

    /// Checks that the stream ended between capsules.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when it ended inside one: RFC 9297 §3.3
    /// makes that a malformed stream.
    pub fn finish(&self) -> Result<(), Error> {
        if self.buffer.is_empty() && self.skipping == 0 {
            Ok(())
        } else {
            Err(Error::Protocol("the stream ended inside a capsule".into()))
        }
    }
}

/// The `Capsule-Protocol` header field (RFC 9297 §3.4).
pub struct CapsuleProtocol;

impl CapsuleProtocol {
    /// The field's name.
    pub const FIELD: &'static str = "capsule-protocol";
    /// The value that says the stream carries capsules: the Boolean true.
    pub const VALUE: &'static str = "?1";

    /// Whether `headers` say the stream carries capsules.
    ///
    /// RFC 9297 §3.4: the value is a Structured Fields Boolean, true when the
    /// protocol is in use; a value that is not a Boolean, or does not parse,
    /// is ignored, which is the same as the field being absent. Parameters
    /// are ignored too.
    pub fn present(headers: &Headers) -> bool {
        let mut lines = headers.get_all_bytes(Self::FIELD);
        let (Some(line), None) = (lines.next(), lines.next()) else {
            return false;
        };

        matches!(Item::parse(line), Ok(Item { bare: BareItem::Boolean(true), .. }))
    }

    /// Says in `headers` that the stream carries capsules.
    pub fn announce(headers: &mut Headers) {
        headers.set(Self::FIELD, Self::VALUE);
    }

    /// The fields a message that uses the Capsule Protocol must not carry
    /// (RFC 9297 §3.2): its stream holds capsules, not content.
    pub const FORBIDDEN_FIELDS: [&'static str; 3] = ["content-length", "content-type", "transfer-encoding"];

    /// The statuses a response that uses the Capsule Protocol must not have
    /// (RFC 9297 §3.2): No Content, Reset Content and Partial Content.
    pub const FORBIDDEN_STATUSES: [u16; 3] = [204, 205, 206];

    /// Checks that `message`, a request or response of an exchange that uses
    /// the Capsule Protocol, may start it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a message carrying `Content-Length`,
    /// `Content-Type` or `Transfer-Encoding`, or a response of 204, 205 or
    /// 206: RFC 9297 §3.2 has the receiver treat it as malformed.
    pub fn check(message: &Message) -> Result<(), Error> {
        if let Some(name) = Self::FORBIDDEN_FIELDS.into_iter().find(|name| message.headers.get_all_bytes(name).next().is_some()) {
            return Err(Error::Protocol(format!("a message that starts the Capsule Protocol carries {name}")));
        }
        if let Some(status) = message.status_code.filter(|status| Self::FORBIDDEN_STATUSES.contains(status)) {
            return Err(Error::Protocol(format!("a response that starts the Capsule Protocol has status {status}")));
        }
        Ok(())
    }
}
