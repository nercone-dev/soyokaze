//! Address validation tokens, which a QUIC server hands out in a Retry.
//!
//! RFC 9000 §8.1.2 leaves the token's format to the server. §8.1.4 asks that
//! a Retry token let the server check that the client's address *and port*
//! are unchanged, that it be honoured only for a short time, and that its
//! replay be prevented or limited. The token here is sealed with
//! HMAC-SHA256 under a key no one else holds:
//!
//! ```text
//! format (2) | tag (32) | issued (8) | family (1) | address (4 or 16) | port (2)
//!                       | Retry SCID length (1) | Retry SCID | original DCID
//! ```
//!
//! `format` marks a token as a Retry token of this crate's, so that one that
//! fails to validate can be told from a token this endpoint never issued
//! (RFC 9000 §8.1.1 asks a server to tell its kinds of token apart): the
//! first is refused with `INVALID_TOKEN` (§8.1.2), the second treated as no
//! token at all (§8.1.3). The tag covers everything after it. `issued` is the milliseconds since the
//! [`AddressTokens`] was made, which is enough to expire a token, since only
//! the endpoint that issued it ever reads it. The Retry's source connection
//! ID is bound so that the token is good only in an Initial sent to that ID
//! — which is what a client answering the Retry does — so replaying it
//! reaches the connection it already started rather than starting another; the
//! listener keeps that ID reserved for longer than a token lives
//! ([`QUICRoutes::retire`]).
//!
//! [`QUICRoutes::retire`]: crate::versions::quic::QUICRoutes::retire
//! The original destination connection ID rides along because the server has
//! to echo it in its transport parameters (RFC 9000 §7.3) and keeps no state
//! of its own until the token comes back.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::versions::common::Error;

/// Issues and checks the address validation tokens of one endpoint.
pub struct AddressTokens {
    key: [u8; AddressTokens::KEY_LEN],
    epoch: Instant,
    /// How long a token is honoured after it was issued.
    pub lifetime: Duration,
}

impl AddressTokens {
    /// In octets, the HMAC key.
    pub const KEY_LEN: usize = 32;
    /// The octets every Retry token this crate issues starts with.
    pub const FORMAT: [u8; 2] = *b"R1";
    /// In octets, the tag that follows the format.
    pub const TAG_LEN: usize = 32;
    /// In octets, everything before the address: the format, the tag, the
    /// issue time and the address family.
    pub const HEADER_LEN: usize = Self::FORMAT.len() + Self::TAG_LEN + 8 + 1;
    /// The longest a listener honours a token for, whatever its handshake
    /// deadline: a client answers a Retry within a round trip, and a token
    /// that lives longer only widens the window for replaying it.
    pub const LIFETIME: Duration = Duration::from_secs(10);

    /// A token issuer with a fresh random key, whose tokens are honoured for
    /// `lifetime`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no random key can be had.
    pub fn new(lifetime: Duration) -> Result<Self, Error> {
        let mut key = [0u8; Self::KEY_LEN];
        boring::rand::rand_bytes(&mut key).map_err(Error::tls)?;
        Ok(Self { key, epoch: Instant::now(), lifetime })
    }

    /// What of `peer` a token is bound to: the family octet, then the
    /// address and port octets.
    fn bound(peer: &SocketAddr) -> (u8, Vec<u8>) {
        let (family, mut octets) = match peer.ip() {
            IpAddr::V4(ip) => (4, ip.octets().to_vec()),
            IpAddr::V6(ip) => (6, ip.octets().to_vec()),
        };
        octets.extend_from_slice(&peer.port().to_be_bytes());
        (family, octets)
    }

    /// Issues a token for a client at `peer`, whose first Initial was sent
    /// to `original_dcid`, for a Retry whose source connection ID is
    /// `retry_scid`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `retry_scid` is longer than a
    /// connection ID can be, and [`Error::TLS`] when the tag cannot be
    /// computed.
    pub fn issue(&self, original_dcid: &[u8], retry_scid: &[u8], peer: &SocketAddr, now: Instant) -> Result<Vec<u8>, Error> {
        let retry_len = u8::try_from(retry_scid.len()).map_err(|_| Error::Invalid("a connection ID is at most 255 octets".into()))?;
        let issued = u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX);
        let (family, bound) = Self::bound(peer);

        let mut token = Vec::with_capacity(Self::HEADER_LEN + bound.len() + 1 + retry_scid.len() + original_dcid.len());
        token.extend_from_slice(&Self::FORMAT);
        token.resize(Self::FORMAT.len() + Self::TAG_LEN, 0);
        token.extend_from_slice(&issued.to_be_bytes());
        token.push(family);
        token.extend_from_slice(&bound);
        token.push(retry_len);
        token.extend_from_slice(retry_scid);
        token.extend_from_slice(original_dcid);

        let sealed = Self::FORMAT.len() + Self::TAG_LEN;
        let tag = boring::hash::hmac_sha256(&self.key, &token[sealed..]).map_err(Error::tls)?;
        token[Self::FORMAT.len()..sealed].copy_from_slice(&tag);
        Ok(token)
    }

    /// Whether `token` is laid out as a Retry token of this crate's, whether
    /// or not it validates: one that does not is an invalid Retry token
    /// (RFC 9000 §8.1.2) rather than one this endpoint knows nothing of.
    pub fn is_retry_token(token: &[u8]) -> bool {
        token.len() >= Self::HEADER_LEN && token.starts_with(&Self::FORMAT)
    }

    /// The original destination connection ID a token carries, when the
    /// token is one this issued, to `peer`'s address and port, for a Retry
    /// whose source connection ID was `dcid` — the ID the Initial carrying
    /// the token was sent to — and is not yet expired.
    pub fn validate<'t>(&self, token: &'t [u8], dcid: &[u8], peer: &SocketAddr, now: Instant) -> Option<&'t [u8]> {
        if !Self::is_retry_token(token) {
            return None;
        }

        let (tag, sealed) = token[Self::FORMAT.len()..].split_at(Self::TAG_LEN);
        let expected = boring::hash::hmac_sha256(&self.key, sealed).ok()?;
        if !boring::memcmp::eq(&expected, tag) {
            return None;
        }

        let issued = u64::from_be_bytes(sealed[..8].try_into().ok()?);
        let age = now.saturating_duration_since(self.epoch).saturating_sub(Duration::from_millis(issued));
        if age > self.lifetime {
            return None;
        }

        let (family, bound) = Self::bound(peer);
        let rest = &sealed[8..];
        if rest[0] != family || rest.get(1..1 + bound.len())? != &bound[..] {
            return None;
        }

        let rest = &rest[1 + bound.len()..];
        let retry_len = *rest.first()? as usize;
        if rest.get(1..1 + retry_len)? != dcid {
            return None;
        }

        Some(&rest[1 + retry_len..])
    }
}
