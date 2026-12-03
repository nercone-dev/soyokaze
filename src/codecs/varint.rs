//! QUIC variable-length integers (RFC 9000 §16).
//!
//! Two high bits give the length (1, 2, 4 or 8 octets) and the rest the
//! value, big-endian. QUIC frames, HTTP/3 frames and settings, and the
//! Capsule Protocol of HTTP Datagrams (RFC 9297 §3.2) all count in them,
//! which is why they live here rather than inside QUIC: HTTP/2 and HTTP/1.1
//! carry capsules too, and those builds have no QUIC.

use crate::errors::Error;

/// A QUIC variable-length integer.
pub struct Varint;

impl Varint {
    /// The largest value a variable-length integer can hold.
    pub const MAXIMUM: u64 = (1 << 62) - 1;
    /// The largest a variable-length integer can be, in octets.
    pub const MAX_SIZE: usize = 8;

    /// How many octets a variable-length integer takes: 1, 2, 4 or 8.
    pub fn len(value: u64) -> usize {
        match value {
            0..=0x3f => 1,
            0x40..=0x3fff => 2,
            0x4000..=0x3fff_ffff => 4,
            _ => 8,
        }
    }

    /// Appends a variable-length integer, in the shortest form that holds it.
    ///
    /// # Panics
    ///
    /// Panics when `value` goes past [`Varint::MAXIMUM`], in every build:
    /// anything larger does not fit the encoding, and the two high bits that
    /// carry the length would overwrite it, so a release build would
    /// otherwise write a different number than it was given.
    pub fn encode(out: &mut impl bytes::BufMut, value: u64) {
        assert!(value <= Varint::MAXIMUM, "{value} does not fit a variable-length integer");

        match Varint::len(value) {
            1 => out.put_u8(value as u8),
            2 => out.put_slice(&(value as u16 | 0x4000).to_be_bytes()),
            4 => out.put_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
            _ => out.put_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
        }
    }

    /// Reads a variable-length integer, returning how many octets it took.
    ///
    /// A consumed count of zero means the integer has not fully arrived; the
    /// caller should wait for more of the stream.
    pub fn decode(input: &[u8]) -> (usize, u64) {
        let Some(first) = input.first() else {
            return (0, 0);
        };

        let length = 1 << (first >> 6);
        if input.len() < length {
            return (0, 0);
        }

        let mut value = (first & 0x3f) as u64;
        for octet in &input[1..length] {
            value = value << 8 | *octet as u64;
        }

        (length, value)
    }

    /// Reads a payload that must be exactly one variable-length integer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the integer is incomplete or anything
    /// follows it.
    pub fn only(payload: &[u8], name: &str) -> Result<u64, Error> {
        let (consumed, value) = Varint::decode(payload);

        if consumed == 0 || consumed != payload.len() {
            return Err(Error::Protocol(format!("{name} payload is not a single variable-length integer")));
        }

        Ok(value)
    }
}
