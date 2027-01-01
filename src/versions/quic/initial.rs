//! Initial packets, read and written without a connection.
//!
//! RFC 9001 §5.2: Initial packets are protected with keys every observer can
//! derive from the client's first Destination Connection ID, so that a
//! server can read and answer them before any handshake state exists. This
//! module is that derivation and protection for QUIC version 1, with the
//! long-header parsing it needs (RFC 9000 §17.2.2), and the one packet a
//! listener builds with them: an Initial carrying a CONNECTION_CLOSE, for
//! refusing a client before any connection exists (RFC 9000 §8.1.2, §10.2.3).
//!
//! `quiche` does all of this inside a connection, which a listener has not
//! made yet when it decides to refuse; making one would run the first step of
//! the TLS handshake, the very work address validation exists to avoid.

use crate::versions::common::Error;
use crate::versions::quic::Varint;

/// The keys that protect Initial packets sent in one direction.
#[derive(Clone, PartialEq, Eq)]
pub struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

/// Where the parts of a long-header Initial packet sit (RFC 9000 §17.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialHeader {
    /// The version the packet names.
    pub version: u32,
    /// The Destination Connection ID.
    pub dcid: Vec<u8>,
    /// The Source Connection ID.
    pub scid: Vec<u8>,
    /// The token.
    pub token: Vec<u8>,
    /// Where the packet number starts.
    pub pn_offset: usize,
    /// The Length field: the packet number and the protected payload.
    pub length: usize,
}

impl InitialKeys {
    /// QUIC version 1 (RFC 9000).
    pub const VERSION: u32 = 1;
    /// `initial_salt` of QUIC version 1 (RFC 9001 §5.2).
    ///
    /// This is not a secret and must not be one: RFC 9001 fixes this value
    /// for every implementation, so that any observer can remove the
    /// protection of an Initial packet. It is what lets a server read and
    /// answer one before a handshake exists, and replacing it with a random
    /// or configured value would only make every peer unable to read us.
    pub const SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
    /// In octets, the AEAD tag every protected payload ends with.
    pub const TAG_LEN: usize = 16;
    /// In octets, the sample header protection is computed from (RFC 9001
    /// §5.4.2).
    pub const SAMPLE_LEN: usize = 16;
    /// The packet type bits of an Initial in version 1, in place in the first
    /// octet.
    pub const INITIAL: u8 = 0x00;

    /// The keys protecting what a client sends, for a client whose first
    /// Initial went to `dcid`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the HMAC underneath fails.
    pub fn client(dcid: &[u8]) -> Result<Self, Error> {
        Self::derive(dcid, "client in")
    }

    /// The keys protecting what a server sends, for a client whose first
    /// Initial went to `dcid`.
    ///
    /// # Errors
    ///
    /// As [`InitialKeys::client`].
    pub fn server(dcid: &[u8]) -> Result<Self, Error> {
        Self::derive(dcid, "server in")
    }

    /// The AEAD key.
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// The AEAD IV.
    pub fn iv(&self) -> &[u8; 12] {
        &self.iv
    }

    /// The header protection key.
    pub fn hp(&self) -> &[u8; 16] {
        &self.hp
    }

    fn derive(dcid: &[u8], direction: &str) -> Result<Self, Error> {
        let secret: [u8; 32] = Self::expand_label(&Self::secret(dcid)?, direction)?;
        Ok(Self { key: Self::expand_label(&secret, "quic key")?, iv: Self::expand_label(&secret, "quic iv")?, hp: Self::expand_label(&secret, "quic hp")? })
    }

    /// `initial_secret` for a client whose first Initial went to `dcid`
    /// (RFC 9001 §5.2): HKDF-Extract with SHA-256 (RFC 5869 §2.2) of `dcid`
    /// under [`InitialKeys::SALT`], which is the HMAC of `dcid` keyed with
    /// the salt.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the HMAC fails.
    pub fn secret(dcid: &[u8]) -> Result<[u8; 32], Error> {
        boring::hash::hmac_sha256(&Self::SALT, dcid).map_err(Error::tls)
    }

    /// HKDF-Expand-Label with SHA-256 and an empty context (RFC 8446 §7.1),
    /// for an output of `N` octets. `N` is at most 32, one HKDF-Expand block
    /// (RFC 5869 §2.3), which is all QUIC's Initial keys need; a larger `N`
    /// does not compile.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a label longer than 249 octets, and
    /// [`Error::TLS`] when the HMAC fails.
    pub fn expand_label<const N: usize>(secret: &[u8], label: &str) -> Result<[u8; N], Error> {
        const { assert!(N <= 32, "HKDF-Expand-Label is only written here for one block") };

        const PREFIX: &[u8] = b"tls13 ";
        let Ok(label_len) = u8::try_from(PREFIX.len() + label.len()) else {
            return Err(Error::Invalid("an HKDF label is at most 255 octets".into()));
        };

        // HkdfLabel { uint16 length; opaque label<7..255>; opaque context<0..255>; },
        // followed by HKDF-Expand's counter octet for the first block.
        let mut info = Vec::with_capacity(2 + 1 + usize::from(label_len) + 1 + 1);
        info.extend_from_slice(&(N as u16).to_be_bytes());
        info.push(label_len);
        info.extend_from_slice(PREFIX);
        info.extend_from_slice(label.as_bytes());
        info.push(0);
        info.push(1);

        let block = boring::hash::hmac_sha256(secret, &info).map_err(Error::tls)?;
        let mut out = [0u8; N];
        out.copy_from_slice(&block[..N]);
        Ok(out)
    }

    /// The AEAD nonce for packet number `pn` (RFC 9001 §5.3): the IV with
    /// the packet number, left-padded, XORed into its end.
    pub fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (octet, pn) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *octet ^= pn;
        }
        nonce
    }

    /// The header protection mask for a sample (RFC 9001 §5.4.3): the first
    /// five octets of AES-128 applied to it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when AES fails.
    pub fn mask(&self, sample: &[u8; Self::SAMPLE_LEN]) -> Result<[u8; 5], Error> {
        let mut crypter = boring::symm::Crypter::new(boring::symm::Cipher::aes_128_ecb(), boring::symm::Mode::Encrypt, &self.hp, None).map_err(Error::tls)?;
        crypter.pad(false);

        let mut out = [0u8; Self::SAMPLE_LEN * 2];
        let written = crypter.update(sample, &mut out).map_err(Error::tls)?;
        if written < 5 {
            return Err(Error::TLS("AES produced no block for the header protection sample".into()));
        }

        let mut mask = [0u8; 5];
        mask.copy_from_slice(&out[..5]);
        Ok(mask)
    }

    /// Protects a long-header packet: encrypts `payload` after `header` and
    /// then masks the header (RFC 9001 §5.3, §5.4).
    ///
    /// `header` runs up to and including the packet number, which is its
    /// last `pn_len` octets and stands for `pn`; its Length field must
    /// already count those octets, the payload and the tag. The payload has
    /// to be long enough for a sample: at least `4 - pn_len` octets past the
    /// packet number, plus the tag (§5.4.2).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `pn_len` is not 1 to 4 or the payload
    /// is too short to sample, and [`Error::TLS`] when the AEAD or AES fails.
    pub fn protect(&self, header: &[u8], pn_len: usize, pn: u64, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if !(1..=4).contains(&pn_len) || header.len() < pn_len + 1 {
            return Err(Error::Invalid("a packet number is one to four octets, after the first".into()));
        }
        if payload.len() + pn_len < 4 {
            return Err(Error::Invalid("the payload is too short to sample for header protection".into()));
        }

        let nonce = self.nonce(pn);
        let mut tag = [0u8; Self::TAG_LEN];
        let sealed = boring::symm::encrypt_aead(boring::symm::Cipher::aes_128_gcm(), &self.key, Some(&nonce), header, payload, &mut tag).map_err(Error::tls)?;

        let mut packet = Vec::with_capacity(header.len() + sealed.len() + Self::TAG_LEN);
        packet.extend_from_slice(header);
        packet.extend_from_slice(&sealed);
        packet.extend_from_slice(&tag);

        let pn_offset = header.len() - pn_len;
        let mask = self.mask(&Self::sample(&packet, pn_offset)?)?;
        packet[0] ^= mask[0] & 0x0f;
        for (octet, mask) in packet[pn_offset..pn_offset + pn_len].iter_mut().zip(&mask[1..]) {
            *octet ^= mask;
        }

        Ok(packet)
    }

    /// Removes the protection from the long-header packet at the front of
    /// `packet`, whose header is `header`, and returns its packet number as
    /// written and its payload.
    ///
    /// The packet number is returned as the truncated value the packet
    /// carries; a client's first Initial is the only packet this is meant
    /// for, and nothing has been received to expand it against.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the packet is shorter than its
    /// header says or does not authenticate, and [`Error::TLS`] when AES
    /// fails.
    pub fn open(&self, packet: &[u8], header: &InitialHeader) -> Result<(u64, Vec<u8>), Error> {
        let end = header.pn_offset.checked_add(header.length).filter(|end| *end <= packet.len());
        let Some(end) = end else {
            return Err(Error::Protocol("the packet is shorter than its Length field".into()));
        };

        let mask = self.mask(&Self::sample(packet, header.pn_offset)?)?;
        let first = packet[0] ^ (mask[0] & 0x0f);
        let pn_len = usize::from(first & 0x03) + 1;

        if header.length < pn_len + Self::TAG_LEN {
            return Err(Error::Protocol("the packet is too short to carry a payload".into()));
        }

        let mut aad = packet[..header.pn_offset + pn_len].to_vec();
        aad[0] = first;
        let mut pn = 0u64;
        for (octet, mask) in aad[header.pn_offset..].iter_mut().zip(&mask[1..]) {
            *octet ^= mask;
            pn = pn << 8 | u64::from(*octet);
        }

        let body = &packet[header.pn_offset + pn_len..end];
        let (sealed, tag) = body.split_at(body.len() - Self::TAG_LEN);
        let nonce = self.nonce(pn);
        let payload = boring::symm::decrypt_aead(boring::symm::Cipher::aes_128_gcm(), &self.key, Some(&nonce), &aad, sealed, tag)
            .map_err(|_| Error::Protocol("the packet does not authenticate".into()))?;

        Ok((pn, payload))
    }

    /// The header protection sample of a packet whose packet number starts
    /// at `pn_offset`: the 16 octets four past it (RFC 9001 §5.4.2).
    fn sample(packet: &[u8], pn_offset: usize) -> Result<[u8; Self::SAMPLE_LEN], Error> {
        let start = pn_offset + 4;
        let Some(sample) = packet.get(start..start + Self::SAMPLE_LEN) else {
            return Err(Error::Protocol("the packet is too short to sample for header protection".into()));
        };

        let mut out = [0u8; Self::SAMPLE_LEN];
        out.copy_from_slice(sample);
        Ok(out)
    }

    /// An Initial that closes a connection with a transport error before it
    /// exists, from a server to the client whose Initial is `header`
    /// (RFC 9000 §10.2.3, §19.19).
    ///
    /// It is protected with the server's Initial keys for the ID the client
    /// sent to, is sent to the client's own ID from `scid`, and carries a
    /// CONNECTION_CLOSE with `code`, no frame type and no reason, under
    /// packet number 0. Only version 1 is written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for any other version, [`Error::Invalid`]
    /// for a connection ID longer than 20 octets, and as
    /// [`InitialKeys::protect`].
    pub fn close(header: &InitialHeader, scid: &[u8], code: u64) -> Result<Vec<u8>, Error> {
        if header.version != Self::VERSION {
            return Err(Error::Version(format!("QUIC version {:#x} is not written here", header.version)));
        }

        let (Ok(dcid_len), Ok(scid_len)) = (u8::try_from(header.scid.len()), u8::try_from(scid.len())) else {
            return Err(Error::Invalid("a connection ID is at most 20 octets".into()));
        };
        if dcid_len > 20 || scid_len > 20 {
            return Err(Error::Invalid("a connection ID is at most 20 octets".into()));
        }

        // CONNECTION_CLOSE (0x1c): the error code, the frame type that
        // caused it (none), and an empty reason phrase.
        let mut payload = Vec::with_capacity(16);
        payload.push(0x1c);
        Varint::encode(&mut payload, code);
        Varint::encode(&mut payload, 0);
        Varint::encode(&mut payload, 0);

        let pn_len = 1;
        let mut packet = Vec::with_capacity(64);
        packet.push(0xc0 | Self::INITIAL | (pn_len as u8 - 1));
        packet.extend_from_slice(&Self::VERSION.to_be_bytes());
        packet.push(dcid_len);
        packet.extend_from_slice(&header.scid);
        packet.push(scid_len);
        packet.extend_from_slice(scid);
        // No token: a server never sends one in an Initial (RFC 9000 §17.2.2).
        Varint::encode(&mut packet, 0);
        // Two octets always, so the length is fixed before it is known.
        packet.extend_from_slice(&(0x4000 | (pn_len + payload.len() + Self::TAG_LEN) as u16).to_be_bytes());
        packet.push(0);

        Self::server(&header.dcid)?.protect(&packet, pn_len, 0, &payload)
    }
}

impl std::fmt::Debug for InitialKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InitialKeys { .. }")
    }
}

impl InitialHeader {
    /// The packet type bits of a 0-RTT packet in version 1, in place in the
    /// first octet.
    pub const ZERO_RTT: u8 = 0x10;
    /// The packet type bits of a Retry in version 1, in place in the first
    /// octet.
    pub const RETRY: u8 = 0x30;

    /// The packets coalesced in one datagram (RFC 9000 §12.2), as ranges of
    /// it, each with whether it is a version 1 0-RTT packet.
    ///
    /// Long-header packets of version 1 end where their Length field says;
    /// a short-header packet, a long header of another version, and anything
    /// that does not parse run to the end of the datagram, as they would for
    /// the connection reading them. Nothing is decrypted, so this says only
    /// what the headers claim.
    pub fn packets(datagram: &[u8]) -> Vec<(std::ops::Range<usize>, bool)> {
        let mut packets = Vec::new();
        let mut start = 0;

        while start < datagram.len() {
            let rest = &datagram[start..];
            let end = Self::long_length(rest).map_or(datagram.len(), |len| start + len);
            // The header form bit and the type bits: a long header of type 0-RTT.
            let zero_rtt = (rest[0] & 0xb0) == (0x80 | Self::ZERO_RTT) && rest.get(1..5) == Some(&InitialKeys::VERSION.to_be_bytes()[..]);
            packets.push((start..end, zero_rtt));
            start = end;
        }

        packets
    }

    /// Whether any version 1 packet coalesced in `datagram` (RFC 9000 §12.2)
    /// is an Initial, as far as the headers say: the datagrams a server MUST
    /// discard when they are smaller than 1200 octets (§14.1).
    ///
    /// Packets are walked as [`InitialHeader::packets`] walks them, without
    /// allocating; a short header, a long header of another version, and a
    /// header that does not parse end the walk, since nothing after them can
    /// be told apart.
    pub fn carried(datagram: &[u8]) -> bool {
        let mut rest = datagram;

        while let Some(header) = LongHeader::parse(rest) {
            if rest[0] & 0x30 == InitialKeys::INITIAL {
                return true;
            }

            let Some(end) = header.pn_offset.checked_add(header.length).filter(|end| *end <= rest.len()) else {
                return false;
            };
            rest = &rest[end..];
        }

        false
    }

    /// The length of the version 1 long-header packet at the front of
    /// `packet`, when it has one that fits.
    fn long_length(packet: &[u8]) -> Option<usize> {
        let header = LongHeader::parse(packet)?;
        let end = header.pn_offset.checked_add(header.length)?;
        (end <= packet.len()).then_some(end)
    }

    /// Reads the header of the long-header Initial at the front of `packet`
    /// (RFC 9000 §17.2.2), or `None` when it is not one: a short header, a
    /// packet type other than Initial in version 1, a connection ID longer
    /// than 20 octets, or a header cut short.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        if *packet.first()? & 0x30 != InitialKeys::INITIAL {
            return None;
        }

        Self::parse_long(packet)
    }

    /// Reads the version 1 long header at the front of `packet`, whatever
    /// its type but Retry (RFC 9000 §17.2): the connection IDs, the token
    /// that only an Initial carries (empty for the others), and the Length
    /// field. `None` when it is not one, when a connection ID is longer than
    /// 20 octets, or when the header is cut short.
    ///
    /// A Retry has no Length field and is never coalesced, so it is not read
    /// here.
    pub fn parse_long(packet: &[u8]) -> Option<Self> {
        let header = LongHeader::parse(packet)?;
        Some(Self {
            version: header.version,
            dcid: header.dcid.to_vec(),
            scid: header.scid.to_vec(),
            token: header.token.to_vec(),
            pn_offset: header.pn_offset,
            length: header.length,
        })
    }
}

/// A version 1 long header (RFC 9000 §17.2), read in place: what
/// [`InitialHeader::parse_long`] reads, with the connection IDs and the token
/// borrowed from the packet rather than copied.
///
/// Splitting a datagram into its coalesced packets
/// ([`InitialHeader::packets`]) needs only where each one ends, so it reads
/// this and allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongHeader<'a> {
    /// The version the packet names.
    pub version: u32,
    /// The Destination Connection ID.
    pub dcid: &'a [u8],
    /// The Source Connection ID.
    pub scid: &'a [u8],
    /// The token, which only an Initial carries; empty for the others.
    pub token: &'a [u8],
    /// Where the packet number starts.
    pub pn_offset: usize,
    /// The Length field: the packet number and the protected payload.
    pub length: usize,
}

impl<'a> LongHeader<'a> {
    /// Reads the version 1 long header at the front of `packet`, whatever
    /// its type but Retry, or `None` when it is not one, when a connection
    /// ID is longer than 20 octets, or when the header is cut short.
    ///
    /// A Retry has no Length field and is never coalesced, so it is not read
    /// here.
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        let first = *packet.first()?;
        if first & 0xc0 != 0xc0 {
            return None;
        }

        let version = u32::from_be_bytes(packet.get(1..5)?.try_into().ok()?);
        if version != InitialKeys::VERSION {
            return None;
        }

        let mut at: usize = 5;
        let mut take = |len: usize| -> Option<&'a [u8]> {
            let part = packet.get(at..at.checked_add(len)?)?;
            at += len;
            Some(part)
        };

        let dcid_len = usize::from(*take(1)?.first()?);
        let dcid = take(dcid_len)?;
        let scid_len = usize::from(*take(1)?.first()?);
        let scid = take(scid_len)?;
        if dcid_len > 20 || scid_len > 20 {
            return None;
        }

        // The packet type bits, in place in the first octet.
        let token = match first & 0x30 {
            InitialKeys::INITIAL => {
                let (used, token_len) = Varint::decode(packet.get(at..)?);
                if used == 0 {
                    return None;
                }
                at += used;
                let token = packet.get(at..at.checked_add(usize::try_from(token_len).ok()?)?)?;
                at += token.len();
                token
            }
            InitialHeader::RETRY => return None,
            _ => &[],
        };

        let (used, length) = Varint::decode(packet.get(at..)?);
        if used == 0 {
            return None;
        }
        at += used;

        Some(Self { version, dcid, scid, token, pn_offset: at, length: usize::try_from(length).ok()? })
    }
}
