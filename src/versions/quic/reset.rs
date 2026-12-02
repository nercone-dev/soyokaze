//! Stateless resets, which tell a peer that its connection is gone.
//!
//! RFC 9000 §10.3: an endpoint that receives a packet for a connection it no
//! longer has — after a restart, or when the packet reaches a worker that
//! never had it — can answer with a Stateless Reset, a packet that looks like
//! any other short-header packet and ends in a 16-octet token the peer was
//! given for that connection ID. The peer then closes at once instead of
//! waiting out its idle timeout.
//!
//! The endpoint keeps no state for this: §10.3.2 has the token computed from
//! the connection ID under a static key, so a reset can be sent for an ID
//! the endpoint has forgotten:
//!
//! ```text
//! token = first 16 octets of HMAC-SHA256(key, "soyokaze stateless reset" | connection ID)
//! ```
//!
//! A reset closes the connection its ID names, so it must never be sent for
//! a connection that is alive somewhere: RFC 9000 §21.11 has every endpoint
//! that shares a key be arranged so that packets for an ID always reach the
//! one holding its connection. Under `SO_REUSEPORT` the kernel picks a
//! worker by address and port, not by connection ID, so a packet for one
//! worker's connection — sent from another port by anyone who saw the ID —
//! can reach another worker. The key is therefore each listener's own, and
//! a listener answers only IDs it issued itself, which it can tell by a MAC
//! inside the ID ([`StatelessResets::issue`]):
//!
//! ```text
//! connection ID = random (12) | first 4 octets of HMAC-SHA256(key, "soyokaze connection id" | random)
//! ```

use crate::versions::common::Error;

/// Issues the connection IDs of an endpoint, and computes their stateless
/// reset tokens and the resets that carry them.
///
/// One per listener by default. Share one between listeners — through
/// [`QUICConfig::stateless_resets`] — only where packets for a connection ID
/// always reach the listener that holds its connection (RFC 9000 §21.11):
/// otherwise a listener would reset a connection alive on another. Comparing
/// two compares their keys; the key is never printed.
///
/// [`QUICConfig::stateless_resets`]: crate::versions::quic::QUICConfig::stateless_resets
#[derive(Clone)]
pub struct StatelessResets {
    key: [u8; StatelessResets::KEY_LEN],
}

impl StatelessResets {
    /// In octets, the HMAC key.
    pub const KEY_LEN: usize = 32;
    /// In octets, a stateless reset token (RFC 9000 §10.3).
    pub const TOKEN_LEN: usize = 16;
    /// In octets, the smallest a Stateless Reset can be: the first octet,
    /// four unpredictable octets and the token (RFC 9000 §10.3).
    pub const MIN_LEN: usize = 21;
    /// In octets, the largest reset this sends.
    ///
    /// RFC 9000 §10.3 asks that a reset to a packet of 43 octets or fewer be
    /// one octet shorter than it, and leaves the length free above that;
    /// keeping to 43 there makes every reset small.
    pub const MAX_LEN: usize = 43;
    /// What the HMAC input begins with, so the key can be used for nothing
    /// else by accident.
    pub const LABEL: &'static [u8] = b"soyokaze stateless reset";
    /// What the HMAC input for a connection ID's MAC begins with.
    pub const ID_LABEL: &'static [u8] = b"soyokaze connection id";
    /// In octets, the connection IDs [`StatelessResets::issue`] makes.
    pub const ID_LEN: usize = 16;
    /// In octets, the MAC that ends each of them.
    pub const ID_MAC_LEN: usize = 4;

    /// Resets under a fresh random key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no random octets can be had.
    pub fn new() -> Result<Self, Error> {
        let mut key = [0u8; Self::KEY_LEN];
        boring::rand::rand_bytes(&mut key).map_err(Error::tls)?;
        Ok(Self { key })
    }

    /// Resets under a key the caller keeps, for endpoints that should
    /// recognise each other's connection IDs — across a restart, say, or
    /// behind a load balancer that routes by connection ID. Only where
    /// packets for an ID always reach the endpoint holding its connection
    /// (RFC 9000 §21.11).
    pub fn with_key(key: [u8; Self::KEY_LEN]) -> Self {
        Self { key }
    }

    /// A fresh connection ID, random but for a MAC that lets this — and only
    /// this — key recognise it later ([`StatelessResets::issued`]).
    ///
    /// The MAC is computed over the random part, so IDs share no octets an
    /// observer could link them by (RFC 9000 §9.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no random octets or no HMAC can be had.
    pub fn issue(&self) -> Result<[u8; Self::ID_LEN], Error> {
        let mut id = [0u8; Self::ID_LEN];
        let random = Self::ID_LEN - Self::ID_MAC_LEN;
        boring::rand::rand_bytes(&mut id[..random]).map_err(Error::tls)?;

        let mac = self.id_mac(&id[..random])?;
        id[random..].copy_from_slice(&mac);
        Ok(id)
    }

    /// Whether `id` is one [`StatelessResets::issue`] made under this key.
    pub fn issued(&self, id: &[u8]) -> bool {
        if id.len() != Self::ID_LEN {
            return false;
        }

        let random = Self::ID_LEN - Self::ID_MAC_LEN;
        self.id_mac(&id[..random]).is_ok_and(|mac| boring::memcmp::eq(&mac, &id[random..]))
    }

    fn id_mac(&self, random: &[u8]) -> Result<[u8; Self::ID_MAC_LEN], Error> {
        let mut input = Vec::with_capacity(Self::ID_LABEL.len() + random.len());
        input.extend_from_slice(Self::ID_LABEL);
        input.extend_from_slice(random);

        let tag = boring::hash::hmac_sha256(&self.key, &input).map_err(Error::tls)?;
        let mut mac = [0u8; Self::ID_MAC_LEN];
        mac.copy_from_slice(&tag[..Self::ID_MAC_LEN]);
        Ok(mac)
    }

    /// The stateless reset token for connection ID `id`, as `quiche` takes
    /// it: the token's octets read big-endian.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the HMAC cannot be computed.
    pub fn token(&self, id: &[u8]) -> Result<u128, Error> {
        let mut input = Vec::with_capacity(Self::LABEL.len() + id.len());
        input.extend_from_slice(Self::LABEL);
        input.extend_from_slice(id);

        let tag = boring::hash::hmac_sha256(&self.key, &input).map_err(Error::tls)?;
        let mut token = [0u8; Self::TOKEN_LEN];
        token.copy_from_slice(&tag[..Self::TOKEN_LEN]);
        Ok(u128::from_be_bytes(token))
    }

    /// Writes the Stateless Reset that answers a short-header packet of
    /// `received` octets sent to connection ID `id`, and says how long it is.
    ///
    /// `None` when no reset may be sent: RFC 9000 §10.3.3 has every reset be
    /// smaller than the packet that provoked it — which is what keeps two
    /// endpoints from resetting each other forever, and keeps a reset from
    /// amplifying anything — and a reset is at least
    /// [`StatelessResets::MIN_LEN`] long, so a packet of that size or less
    /// goes unanswered. `out` must hold [`StatelessResets::MAX_LEN`] octets.
    ///
    /// The packet is laid out as §10.3 gives it: `01` and six random bits,
    /// random octets, then the token. Random rather than fixed, so that it
    /// cannot be told apart from a short-header packet by anyone else.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no random octets or no HMAC can be had,
    /// and [`Error::Invalid`] when `out` is too small.
    pub fn packet(&self, id: &[u8], received: usize, out: &mut [u8]) -> Result<Option<usize>, Error> {
        if received <= Self::MIN_LEN {
            return Ok(None);
        }

        let len = (received - 1).min(Self::MAX_LEN);
        let Some(out) = out.get_mut(..len) else {
            return Err(Error::Invalid(format!("a stateless reset needs {len} octets")));
        };

        boring::rand::rand_bytes(&mut out[..len - Self::TOKEN_LEN]).map_err(Error::tls)?;
        out[0] = (out[0] & 0x3f) | 0x40;
        out[len - Self::TOKEN_LEN..].copy_from_slice(&self.token(id)?.to_be_bytes());

        Ok(Some(len))
    }
}

impl PartialEq for StatelessResets {
    fn eq(&self, other: &Self) -> bool {
        boring::memcmp::eq(&self.key, &other.key)
    }
}

impl std::fmt::Debug for StatelessResets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StatelessResets { .. }")
    }
}
