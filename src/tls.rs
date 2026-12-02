//! TLS contexts, identities and Encrypted Client Hello.
//!
//! Everything here builds on BoringSSL. The version of HTTP a connection ends
//! up speaking is decided during the handshake by ALPN, so this module is
//! where negotiation happens: [`TLSConfig::client`] and [`TLSConfig::server`]
//! offer the versions, and [`ALPN::negotiated`] reads back what was chosen.
//!
//! What the handshake settled is read back here too: [`ALPN::negotiated`]
//! gives the HTTP version, and [`Security::of`] the TLS version, group and
//! cipher suite that every message crossing the connection is then stamped
//! with.
//!
//! [`ALPN::negotiated`]: crate::types::ALPN::negotiated
//!
//! How a context is tuned beyond its identity and roots — cipher suites,
//! groups, signature algorithms, session tickets, early data and certificate
//! compression — is what [`TLSConfig`] carries, and both sides take one.
//!
//! Encrypted Client Hello encrypts the server name in the handshake, so a
//! watcher sees only the public name. [`ECHKeys`] is what a server holds,
//! [`ECHConfigList`] is what a client is given, and [`ECHStatus`] is how
//! either finds out whether it was actually used.
//!
//! Certificates and keys are taken in whichever encoding they arrive in:
//! [`Format`] tells DER and PEM apart by their contents, so nothing has to be
//! declared. [`Format::certificates`] and [`Format::private_key`] are what read
//! them, and
//! [`Identity::from_pkcs12`] unwraps a `.p12` or `.pfx` archive into the same
//! shape.

use std::io::Write;

use boring::hpke::HpkeKey;
use boring::pkcs12::Pkcs12;
use boring::pkey::{PKey, Private};
use boring::ssl::{
    AlpnError, CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor, SslConnector, SslContextBuilder, SslEchKeys,
    SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use boring::stack::Stack;
use boring::x509::store::{X509Store, X509StoreBuilder};
use boring::x509::X509;
use foreign_types::{ForeignType, ForeignTypeRef};

use crate::errors::Error;
use crate::types::{ALPN, Message, Version};

/// A TLS protocol version, as the two-octet code that appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TLSVersion(pub u16);

impl TLSVersion {
    /// TLS 1.2, the oldest version RFC 8996 still permits.
    pub const V1_2: Self = Self(0x0303);

    /// TLS 1.3, which is the version QUIC carries.
    ///
    /// RFC 9001 admits nothing older underneath QUIC version 1.
    pub const V1_3: Self = Self(0x0304);
}

/// A TLS cipher suite, as the two-octet code that appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TLSCipher(pub u16);

impl TLSCipher {
    /// `TLS_AES_128_GCM_SHA256`, a TLS 1.3 suite (RFC 8446 §B.4).
    pub const AES_128_GCM_SHA256: Self = Self(0x1301);
    /// `TLS_AES_256_GCM_SHA384`, a TLS 1.3 suite (RFC 8446 §B.4).
    pub const AES_256_GCM_SHA384: Self = Self(0x1302);
    /// `TLS_CHACHA20_POLY1305_SHA256`, a TLS 1.3 suite (RFC 8446 §B.4).
    pub const CHACHA20_POLY1305_SHA256: Self = Self(0x1303);

    /// The TLS 1.3 suites BoringSSL implements, by their RFC 8446 names.
    pub const TLS13: [(&'static str, Self); 3] = [
        ("TLS_AES_128_GCM_SHA256", Self::AES_128_GCM_SHA256),
        ("TLS_AES_256_GCM_SHA384", Self::AES_256_GCM_SHA384),
        ("TLS_CHACHA20_POLY1305_SHA256", Self::CHACHA20_POLY1305_SHA256),
    ];

    /// The TLS 1.3 suite `name` stands for, when it names one.
    ///
    /// TLS 1.3 suites are configured apart from the older ones — they fix the
    /// AEAD and hash only, not the key exchange or the signature — which is
    /// why a cipher list has to be split by this before it is installed.
    pub fn tls13(name: &str) -> Option<Self> {
        Self::TLS13.iter().find(|(known, _)| *known == name).map(|(_, cipher)| *cipher)
    }
}

/// A TLS named group, as the two-octet code that appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TLSGroup(pub u16);

/// What the transport underneath a connection turned out to be.
///
/// Read off the handshake once, when the connection is assembled, and stamped
/// onto every message that crosses it by [`Security::apply`] — which is how
/// [`Message::security`] comes to be filled in. A plaintext transport leaves
/// every field at its default, so [`Security::default`] is exactly "nothing
/// underneath".
///
/// [`Security::of`] reads one off a completed TLS handshake, and
/// [`Security::quic`] builds the one a QUIC connection stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Security {
    /// Whether the transport was a secure one, as the `https` scheme and the
    /// `:scheme` pseudo-header reflect it.
    pub secure: bool,
    /// Whether the request arrived in TLS early data, and so may be a replay.
    pub early_data: bool,

    /// Whether the transport underneath was TLS.
    pub tls: bool,
    /// The negotiated TLS version.
    pub tls_version: Option<TLSVersion>,
    /// The negotiated TLS named group.
    pub tls_group: Option<TLSGroup>,
    /// The negotiated TLS cipher suite.
    ///
    /// A QUIC connection leaves this and [`Security::tls_group`] absent: the
    /// QUIC stack does not hand its TLS session out to be read.
    pub tls_cipher: Option<TLSCipher>,

    /// Whether the transport underneath was QUIC.
    pub quic: bool,
    /// The negotiated QUIC version.
    pub quic_version: Option<u32>,
}

impl Security {
    /// Reads the transport facts off a completed handshake.
    ///
    /// The counterpart of [`ALPN::negotiated`]: that reads back which HTTP
    /// version was chosen, this reads back everything else the handshake
    /// settled — the TLS version, named group and cipher suite as their wire
    /// codes, and whether the peer's first flight was accepted as early data. A
    /// code the session does not report is left absent rather than guessed at.
    pub fn of(ssl: &boring::ssl::SslRef) -> Self {
        let version = unsafe { boring_sys::SSL_version(ssl.as_ptr()) };
        let group = unsafe { boring_sys::SSL_get_curve_id(ssl.as_ptr()) };

        Self {
            secure: true,
            early_data: unsafe { boring_sys::SSL_early_data_accepted(ssl.as_ptr()) } != 0,

            tls: true,
            tls_version: u16::try_from(version).ok().filter(|version| *version != 0).map(TLSVersion),
            tls_group: (group != 0).then_some(TLSGroup(group)),
            tls_cipher: ssl.current_cipher().map(|cipher| TLSCipher(cipher.protocol_id())),

            ..Self::default()
        }
    }

    /// What a QUIC connection stands for, of `version` when it is known.
    ///
    /// QUIC is secure by construction and carries TLS 1.3 within it, so both
    /// are set. The cipher suite and named group are left absent: the QUIC
    /// stack does not hand its TLS session out to be read. `None` builds the
    /// facts a connection stands for before its handshake has reported a
    /// version.
    pub fn quic(version: Option<u32>) -> Self {
        Self {
            secure: true,
            tls: true,
            tls_version: Some(TLSVersion::V1_3),
            quic: true,
            quic_version: version,
            ..Self::default()
        }
    }

    /// Stamps these facts onto a message the connection has just received.
    ///
    /// Every version's connection does this on the way in, which is how
    /// [`Message::security`] comes to be filled in, and doing it here rather
    /// than assigning the field at each of the three keeps the three from
    /// drifting apart.
    pub fn apply(&self, message: &mut Message) {
        message.security = *self;
    }
}

/// How a certificate or a private key was encoded.
///
/// The two are the same bytes either way round: PEM is DER in Base64 between
/// `-----BEGIN`/`-----END` lines. The difference that matters here is that one
/// DER blob holds exactly one object, while one PEM blob holds as many as were
/// concatenated into it — which is how a chain, or a chain and its key, is
/// usually shipped in a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Binary DER.
    DER,
    /// Base64 DER between armour lines.
    PEM,
}

impl Format {
    /// The ASN.1 tag every DER object read here opens with: a SEQUENCE.
    pub const SEQUENCE: u8 = 0x30;

    /// The format a blob is in, recognised from its contents.
    ///
    /// The first byte that is not whitespace decides it: DER starts with
    /// [`Format::SEQUENCE`], and anything else is text, so it is read as PEM.
    /// Nothing insists on armour coming first, since a PEM file may open with
    /// a human-readable description of what follows.
    pub fn of(raw: &[u8]) -> Self {
        match raw.iter().find(|byte| !byte.is_ascii_whitespace()) {
            Some(&Self::SEQUENCE) => Self::DER,
            _ => Self::PEM,
        }
    }

    /// Parses every certificate in one blob, DER or PEM.
    ///
    /// A DER blob carries exactly one certificate; a PEM blob carries as many
    /// as it holds, returned in the order they appear. PEM sections that are
    /// not certificates are skipped, so a file holding a chain and its key
    /// parses to the chain alone.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the blob will not parse, or when a PEM blob
    /// carries no certificate at all.
    pub fn certificates(raw: &[u8]) -> Result<Vec<X509>, Error> {
        match Self::of(raw) {
            Self::DER => Ok(vec![X509::from_der(raw).map_err(Error::tls)?]),
            Self::PEM => {
                let parsed = X509::stack_from_pem(raw).map_err(Error::tls)?;

                if parsed.is_empty() {
                    return Err(Error::TLS("PEM data carries no certificate".into()));
                }

                Ok(parsed)
            }
        }
    }

    /// [`Format::certificates`] across several blobs, each DER or PEM.
    ///
    /// Certificates come back in the order the blobs give them, so a chain may
    /// arrive as one PEM bundle, as one blob per certificate, or as a mixture
    /// of the two.
    ///
    /// # Errors
    ///
    /// As [`Format::certificates`].
    pub fn certificate_list(blobs: &[Vec<u8>]) -> Result<Vec<X509>, Error> {
        let mut list = Vec::with_capacity(blobs.len());

        for blob in blobs {
            list.extend(Self::certificates(blob)?);
        }

        Ok(list)
    }

    /// Parses a private key, DER or PEM.
    ///
    /// PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`) and SEC1
    /// (`EC PRIVATE KEY`) are all accepted, in either format; which one it is
    /// is read off the key itself. A key encrypted under a passphrase is not
    /// accepted — decrypt it first, or ship it as PKCS#12 and use
    /// [`Identity::from_pkcs12`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the blob will not parse as any of those.
    pub fn private_key(raw: &[u8]) -> Result<PKey<Private>, Error> {
        match Self::of(raw) {
            Self::DER => PKey::private_key_from_der(raw).map_err(Error::tls),
            Self::PEM => PKey::private_key_from_pem(raw).map_err(Error::tls),
        }
    }
}

/// The TLS details a context is built with, beyond its identity and roots.
///
/// Every field has a default that is safe on its own, so
/// `TLSConfig::default()` is the configuration to start from rather than an
/// empty one: TLS 1.2 and 1.3 only, [`TLSConfig::CIPHERS`],
/// [`TLSConfig::GROUPS`] and [`TLSConfig::SIGNATURE_ALGORITHMS`], the
/// server's suite order, session tickets on, early data off and certificates
/// uncompressed. Each list admits only forward-secret, authenticated
/// encryption and ECDSA signatures, so the defaults serve and reach only peers
/// that hold an ECDSA certificate; widen [`TLSConfig::ciphers`] and
/// [`TLSConfig::signature_algorithms`] to deal with RSA ones.
///
/// The string fields take the OpenSSL list syntax, entries separated by `:`
/// and most preferred first — the same strings an Nginx `ssl_ciphers`,
/// `ssl_ecdh_curve` or `SignatureAlgorithms` directive would carry. `None`
/// takes the list named above, never BoringSSL's own, wider default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TLSConfig {
    /// The cipher suites to allow, for TLS 1.2 and 1.3 in one list, most
    /// preferred first.
    ///
    /// Entries with an RFC 8446 name ([`TLSCipher::TLS13`]) restrict and
    /// order TLS 1.3; every other entry restricts and orders TLS 1.2, and an
    /// entry BoringSSL does not know fails the build of the context rather
    /// than being skipped. A list with no TLS 1.3 entry leaves TLS 1.3 to
    /// BoringSSL's built-in suites, and a list with no TLS 1.2 entry is only
    /// accepted with [`TLSConfig::minimum_version`] at TLS 1.3. `None` is
    /// [`TLSConfig::CIPHERS`].
    pub ciphers: Option<String>,

    /// The key exchange groups to offer, most preferred first.
    ///
    /// Which names exist — `P-256`, `P-384`, `X25519`, `X25519MLKEM768`,
    /// `MLKEM1024` and so on — depends on the BoringSSL linked in, and a name
    /// it does not know fails the build of the context. `None` is
    /// [`TLSConfig::GROUPS`], less the groups this BoringSSL does not
    /// implement; see [`TLSConfig::default_groups`].
    pub groups: Option<String>,

    /// The signature algorithms to accept and sign with, as
    /// `ecdsa_secp384r1_sha384` names, most preferred first.
    ///
    /// `None` is [`TLSConfig::SIGNATURE_ALGORITHMS`].
    pub signature_algorithms: Option<String>,

    /// Whether the server's suite order wins over the client's.
    ///
    /// On by default, so the order of [`TLSConfig::ciphers`] decides rather
    /// than whatever a client happens to list first. Off, the client's order
    /// decides among the suites the server allows. Read by a server, for TLS
    /// 1.2 and 1.3 alike; a client's context ignores it.
    ///
    /// BoringSSL applies the same switch to key exchange groups: on, the
    /// order of [`TLSConfig::groups`] decides too, so a client that sent a key
    /// share only for a group the server ranks lower is asked for another
    /// with a HelloRetryRequest, one extra round trip.
    pub prefer_server_ciphers: bool,

    /// Whether sessions may resume over tickets. On by default; turning it
    /// off trades resumption away so no ticket key ever protects a past
    /// session.
    pub session_tickets: bool,

    /// Whether early data is allowed on a resumed session. Off by default;
    /// whether a message actually rode in on it shows in
    /// [`Security::early_data`].
    pub early_data: bool,

    /// Whether certificates are compressed with zlib, as RFC 8879 describes.
    ///
    /// A server compresses what it serves, a client decompresses what it is
    /// served, and either falls back to plain certificates against a peer
    /// that does not join in.
    pub certificate_compression: bool,

    /// The oldest TLS version a context built from this will negotiate.
    ///
    /// [`TLSConfig::MINIMUM_VERSION`] (TLS 1.2) by default. Raise it to
    /// [`TLSVersion::V1_3`] to refuse TLS 1.2 as well. Anything older than
    /// TLS 1.2, and any code that names no version BoringSSL knows, is
    /// refused when a context is built: RFC 8996 says TLS 1.0 and 1.1 MUST
    /// NOT be negotiated. A QUIC context speaks TLS 1.3 whatever this says
    /// (RFC 9001 §4.2).
    pub minimum_version: TLSVersion,
}

impl Default for TLSConfig {
    fn default() -> Self {
        Self {
            ciphers: None,
            groups: None,
            signature_algorithms: None,
            prefer_server_ciphers: true,
            session_tickets: true,
            early_data: false,
            certificate_compression: false,
            minimum_version: Self::MINIMUM_VERSION,
        }
    }
}

impl TLSConfig {
    /// The oldest TLS version any context built here will ever negotiate,
    /// and the default for [`TLSConfig::minimum_version`].
    ///
    /// RFC 8996 deprecates TLS 1.0 and 1.1 and says they MUST NOT be
    /// negotiated, so this is a floor rather than a preference: a peer that
    /// only offers something older fails the handshake instead of falling
    /// back to it, and [`TLSConfig::minimum_version`] may raise it but never
    /// lower it.
    pub const MINIMUM_VERSION: TLSVersion = TLSVersion::V1_2;

    /// The cipher suites [`TLSConfig::ciphers`] stands for when it is `None`.
    ///
    /// AES-256-GCM before AES-128-GCM for TLS 1.3, and for TLS 1.2 only
    /// ECDHE with ECDSA and AES-256-GCM: forward secrecy and an AEAD always,
    /// the larger key first. ChaCha20-Poly1305, CBC suites, RSA key transport
    /// and static or finite-field Diffie-Hellman are left out.
    pub const CIPHERS: &'static str = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384";

    /// The key exchange groups [`TLSConfig::groups`] stands for when it is
    /// `None`, most preferred first, by the names IANA registers them under.
    ///
    /// Post-quantum groups (hybrids first, then pure ML-KEM) come before the
    /// classical NIST curves they fall back to. X25519 alone is left out.
    /// Not every BoringSSL implements every group here, so the list a context
    /// actually gets is [`TLSConfig::default_groups`].
    pub const GROUPS: [&'static str; 7] = ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024", "MLKEM768", "secp384r1", "secp256r1"];

    /// The signature algorithms [`TLSConfig::signature_algorithms`] stands
    /// for when it is `None`: ECDSA alone, the larger curve first.
    pub const SIGNATURE_ALGORITHMS: &'static str = "ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256";

    /// Whether `key` can sign with at least one of the configured
    /// [`TLSConfig::signature_algorithms`].
    ///
    /// Entries are read by their family: `ecdsa_*` (and OpenSSL's `ECDSA+...`)
    /// need an EC key, and a name that spells a curve (`secp256r1`, `P-384`)
    /// needs that curve; `rsa_*` and `RSA...` need an RSA key; `ed25519` needs
    /// an Ed25519 key. An entry of any other form is taken as usable, so a name
    /// this does not know is left to BoringSSL rather than refused here.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when every entry needs a different kind of key
    /// than the one given, which would otherwise fail every handshake.
    pub fn check_key(&self, key: &PKey<Private>) -> Result<(), Error> {
        use boring::nid::Nid;
        use boring::pkey::Id;

        let list = self.signature_algorithms.as_deref().unwrap_or(Self::SIGNATURE_ALGORITHMS);
        let id = key.id();
        let curve = key.ec_key().ok().and_then(|ec| ec.group().curve_name());

        let usable = list.split(':').map(str::trim).filter(|entry| !entry.is_empty()).any(|entry| {
            let entry = entry.to_ascii_lowercase();
            let rsa = entry.starts_with("rsa");

            if entry.starts_with("ecdsa") {
                let wanted = [("secp256r1", Nid::X9_62_PRIME256V1), ("p-256", Nid::X9_62_PRIME256V1), ("secp384r1", Nid::SECP384R1), ("p-384", Nid::SECP384R1), ("secp521r1", Nid::SECP521R1), ("p-521", Nid::SECP521R1)]
                    .iter()
                    .find(|(name, _)| entry.contains(name))
                    .map(|(_, nid)| *nid);

                id == Id::EC && wanted.map_or(true, |nid| curve == Some(nid))
            } else if rsa {
                matches!(id, Id::RSA | Id::RSA_PSS)
            } else if entry.starts_with("ed25519") {
                id == Id::ED25519
            } else {
                true
            }
        });

        if usable {
            Ok(())
        } else {
            Err(Error::TLS(format!("no signature algorithm in {list:?} can sign with the identity's key")))
        }
    }

    /// The names BoringSSL gives the groups it implements.
    pub fn implemented_groups() -> Vec<&'static str> {
        let count = unsafe { boring_sys::SSL_get_all_group_names(std::ptr::null_mut(), 0) };
        let mut names: Vec<*const std::os::raw::c_char> = vec![std::ptr::null(); count];
        let written = unsafe { boring_sys::SSL_get_all_group_names(names.as_mut_ptr(), names.len()) };
        names.truncate(written);

        // The names are static strings inside BoringSSL's own tables.
        names
            .into_iter()
            .filter(|name| !name.is_null())
            .filter_map(|name| unsafe { std::ffi::CStr::from_ptr(name) }.to_str().ok())
            .collect()
    }

    /// The name BoringSSL knows an IANA group name by, when it differs.
    ///
    /// BoringSSL calls the NIST curves `P-256`, `P-384` and `P-521`, and
    /// reports only those names from `SSL_get_all_group_names`. It also
    /// accepts `prime256v1`, `secp384r1` and `secp521r1` in a list, but not
    /// `secp256r1`, so the IANA names are mapped onto the primary ones.
    pub fn group_name(iana: &str) -> &str {
        match iana {
            "secp256r1" => "P-256",
            "secp384r1" => "P-384",
            "secp521r1" => "P-521",
            name => name,
        }
    }

    /// [`TLSConfig::GROUPS`] as BoringSSL names them, less the groups it does
    /// not implement, joined into one list.
    ///
    /// Groups are matched by name, so a BoringSSL that gains one of the
    /// missing groups under its IANA name picks it up without a change here.
    ///
    /// The linked BoringSSL cannot change while the process runs, so the list
    /// is worked out once and kept; a client building a context per HTTP/3
    /// dial does not redo it.
    pub fn default_groups() -> &'static str {
        static GROUPS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

        GROUPS.get_or_init(|| {
            let implemented = Self::implemented_groups();

            Self::GROUPS.iter().map(|name| Self::group_name(name)).filter(|name| implemented.contains(name)).collect::<Vec<_>>().join(":")
        })
    }

    /// Installs a cipher list on a context, TLS 1.3 entries apart from the
    /// rest, as [`TLSConfig::ciphers`] describes.
    ///
    /// With `prefer_server` off, the TLS 1.3 suites are marked as equally
    /// preferred, which is how BoringSSL lets a server follow the client's
    /// order among them; TLS 1.2 follows the client unless
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE` says otherwise.
    ///
    /// BoringSSL's TLS 1.2 rule syntax (`!`, `-`, `+`, `[a|b]`) has no effect
    /// on TLS 1.3 suites, so an entry that uses it on an RFC 8446 name is
    /// refused rather than silently doing nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL rejects either half, when the
    /// list names no suite at all, when a TLS 1.3 name is used in a rule, and
    /// when the list has no TLS 1.2 entry while `minimum` still admits TLS
    /// 1.2.
    pub fn install_ciphers(list: &str, prefer_server: bool, minimum: TLSVersion, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let mut tls13: Vec<u16> = Vec::new();
        let mut tls12: Vec<&str> = Vec::new();

        for entry in list.split(':').map(str::trim).filter(|entry| !entry.is_empty()) {
            match TLSCipher::tls13(entry) {
                Some(cipher) if !tls13.contains(&cipher.0) => tls13.push(cipher.0),
                Some(_) => {}
                None if TLSCipher::TLS13.iter().any(|(name, _)| entry.contains(name)) => {
                    return Err(Error::TLS(format!("`{entry}`: a TLS 1.3 suite can only be listed by its plain name; leave it out to exclude it")));
                }
                None => tls12.push(entry),
            }
        }

        if tls12.is_empty() && tls13.is_empty() {
            return Err(Error::TLS("the cipher list names no cipher suite".into()));
        }

        if tls12.is_empty() {
            if minimum.0 < TLSVersion::V1_3.0 {
                return Err(Error::TLS("the cipher list has no TLS 1.2 suite, so the minimum version must be TLS 1.3".into()));
            }
        } else {
            builder.set_strict_cipher_list(&tls12.join(":")).map_err(Error::tls)?;
        }

        if !tls13.is_empty() {
            let equal = if prefer_server { 0 } else { boring_sys::SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT as u32 };
            let flags: Vec<u32> = (0..tls13.len()).map(|index| if index + 1 < tls13.len() { equal } else { 0 }).collect();

            if unsafe { boring_sys::SSL_CTX_set1_tls13_ciphers(builder.as_ptr(), tls13.as_ptr(), flags.as_ptr(), tls13.len()) } != 1 {
                return Err(Error::tls(boring::error::ErrorStack::get()));
            }
        }

        Ok(())
    }

    /// The BoringSSL constant for a [`TLSVersion`], when it names one.
    pub fn ssl_version(version: TLSVersion) -> Option<SslVersion> {
        match version {
            TLSVersion::V1_2 => Some(SslVersion::TLS1_2),
            TLSVersion::V1_3 => Some(SslVersion::TLS1_3),
            _ => None,
        }
    }

    /// The BoringSSL constant for [`TLSConfig::minimum_version`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the version is older than
    /// [`TLSConfig::MINIMUM_VERSION`] or names no version this crate knows.
    /// An unknown code is refused rather than guessed at: a floor that
    /// silently became some other floor would be no floor at all.
    pub fn minimum(&self) -> Result<SslVersion, Error> {
        match Self::ssl_version(self.minimum_version) {
            Some(version) if self.minimum_version.0 >= Self::MINIMUM_VERSION.0 => Ok(version),
            _ => Err(Error::TLS(format!("TLS version 0x{:04x} cannot be the minimum; it must be TLS 1.2 or TLS 1.3", self.minimum_version.0))),
        }
    }

    /// Applies every setting to a context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL rejects a list — a name it does
    /// not know, or a list that leaves nothing usable — and as
    /// [`TLSConfig::minimum`].
    pub fn install(&self, builder: &mut SslContextBuilder) -> Result<(), Error> {
        self.install_above(self.minimum_version, builder)
    }

    /// [`TLSConfig::install`] on a context that can never speak anything
    /// older than `floor`, whatever [`TLSConfig::minimum_version`] says.
    ///
    /// A QUIC context passes TLS 1.3 (RFC 9001 §4.2), so a cipher list
    /// without TLS 1.2 suites is fine there even while the TCP contexts
    /// built from the same configuration still admit TLS 1.2.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::install`]; [`TLSConfig::minimum_version`] is checked
    /// even when `floor` is higher.
    pub fn install_above(&self, floor: TLSVersion, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let configured = self.minimum()?;
        let (minimum, version) = match Self::ssl_version(floor) {
            Some(raised) if floor.0 > self.minimum_version.0 => (floor, raised),
            _ => (self.minimum_version, configured),
        };

        builder.set_min_proto_version(Some(version)).map_err(Error::tls)?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3)).map_err(Error::tls)?;

        Self::install_ciphers(self.ciphers.as_deref().unwrap_or(Self::CIPHERS), self.prefer_server_ciphers, minimum, builder)?;

        match &self.groups {
            Some(groups) => builder.set_curves_list(groups).map_err(Error::tls)?,
            None => builder.set_curves_list(Self::default_groups()).map_err(Error::tls)?,
        }

        builder.set_sigalgs_list(self.signature_algorithms.as_deref().unwrap_or(Self::SIGNATURE_ALGORITHMS)).map_err(Error::tls)?;

        if self.prefer_server_ciphers {
            builder.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
        }

        if !self.session_tickets {
            builder.set_options(SslOptions::NO_TICKET);
        }

        unsafe { boring_sys::SSL_CTX_set_early_data_enabled(builder.as_ptr(), i32::from(self.early_data)) };

        if self.certificate_compression {
            builder.add_certificate_compression_algorithm(ZlibCertificateCompressor).map_err(Error::tls)?;
        }

        Ok(())
    }

    /// Turns early data off on a context, whatever [`TLSConfig::install`]
    /// set.
    pub fn disable_early_data(builder: &mut SslContextBuilder) {
        unsafe { boring_sys::SSL_CTX_set_early_data_enabled(builder.as_ptr(), 0) };
    }

    /// Points a context at the roots it should verify against.
    ///
    /// An empty `roots` leaves the platform's trust store in place; otherwise
    /// only the certificates given are trusted. Each is DER or PEM, so one PEM
    /// bundle of roots is as good as one blob apiece.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse or BoringSSL
    /// rejects the store.
    pub fn install_roots(roots: &[Vec<u8>], builder: &mut SslContextBuilder) -> Result<(), Error> {
        if roots.is_empty() {
            builder.set_default_verify_paths().map_err(Error::tls)?;
            return Ok(());
        }

        let mut store = X509StoreBuilder::new().map_err(Error::tls)?;

        for root in Format::certificate_list(roots)? {
            store.add_cert(root).map_err(Error::tls)?;
        }

        builder.set_verify_cert_store(store.build()).map_err(Error::tls)?;
        Ok(())
    }

    /// Builds the store of certificates a client trusts.
    ///
    /// An empty `roots` loads the platform's trust store; otherwise only the
    /// certificates given are in it, each DER or PEM. A store is immutable
    /// once built and may be shared by any number of contexts, which is what
    /// lets a client load it once rather than once per dial — see
    /// [`TLSConfig::quic_client`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse or the
    /// platform store cannot be loaded.
    pub fn trust_store(roots: &[Vec<u8>]) -> Result<X509Store, Error> {
        let mut store = X509StoreBuilder::new().map_err(Error::tls)?;

        if roots.is_empty() {
            store.set_default_paths().map_err(Error::tls)?;
        } else {
            for root in Format::certificate_list(roots)? {
                store.add_cert(root).map_err(Error::tls)?;
            }
        }

        Ok(store.build())
    }

    /// Builds the TLS configuration a client dials with.
    ///
    /// An empty `roots` uses the platform's trust store; otherwise only the
    /// certificates given are trusted, each in DER or PEM. Certificates are
    /// verified either way.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL rejects the configuration or a
    /// certificate will not parse.
    pub fn client(&self, roots: &[Vec<u8>], versions: &[Version]) -> Result<SslConnector, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(Error::tls)?;
        builder.set_alpn_protos(&ALPN::wire(versions)).map_err(Error::tls)?;
        Self::install_roots(roots, &mut builder)?;
        self.install(&mut builder)?;
        Self::read_ahead(&mut builder);

        Ok(builder.build())
    }

    /// Lets a TLS-over-TCP context read ahead of the record it needs.
    ///
    /// Without it, BoringSSL asks the transport for exactly the five octets
    /// of a record header and then exactly the rest of the record: two reads,
    /// and so two system calls, for every record, where the bytes almost
    /// always arrived together. With it, a read takes whatever is waiting, up
    /// to the record buffer, and later records are served from that buffer.
    /// The octets read ahead stay inside the TLS session and come out of it
    /// in order, so nothing above sees a difference; the transport is never
    /// handed back to anyone after TLS starts on it, which is the one case
    /// read-ahead would get wrong. QUIC contexts have no record layer to read
    /// and are left alone.
    pub fn read_ahead(builder: &mut SslContextBuilder) {
        builder.set_read_ahead(true);
    }

    /// Builds the TLS configuration a server accepts with.
    ///
    /// A client that offers ALPN but none of `versions` is failed with a fatal
    /// `no_application_protocol` alert, as RFC 7301 §3.2 asks. Completing the
    /// handshake without a protocol instead, and then serving HTTP/1.1 to it,
    /// is what cross-protocol attacks such as ALPACA rely on: a client that
    /// named only, say, `ftp` would have its connection answered by an HTTP
    /// server holding the same certificate. A client that offers no ALPN at
    /// all never reaches the callback, and is still served the HTTP/1.x that
    /// [`ALPN::negotiated`] falls back to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the identity carries no certificate, when a
    /// certificate or key will not parse, or when BoringSSL rejects the
    /// configuration.
    ///
    /// `tickets` is the set of session ticket keys to seal tickets with, for
    /// a server whose tickets must be readable by other contexts as well;
    /// `None` leaves the context to BoringSSL's own keys, which no other
    /// context shares. See [`TicketKeys`].
    pub fn server(&self, identity: &Identity, versions: &[Version], ech: Option<&ECHKeys>, tickets: Option<&std::sync::Arc<TicketKeys>>) -> Result<SslAcceptor, Error> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(Error::tls)?;
        self.check_key(&identity.private_key()?)?;
        identity.install(&mut builder)?;
        self.install(&mut builder)?;
        Self::read_ahead(&mut builder);

        if let Some(tickets) = tickets {
            tickets.install(&mut builder)?;
        }

        let offered = ALPN::list(versions);
        builder.set_alpn_select_callback(move |_ssl, client| ALPN::select(&offered, client).ok_or(AlpnError::ALERT_FATAL));

        if let Some(ech) = ech {
            ech.install(&builder)?;
        }

        Ok(builder.build())
    }

    /// Builds the TLS context a QUIC client uses.
    ///
    /// The server's certificate is verified against `store`, which the
    /// context shares rather than copies: a client builds one with
    /// [`TLSConfig::trust_store`] and hands the same store to every dial.
    /// The context itself cannot be shared the same way, since the QUIC stack
    /// goes on changing it after it is handed over.
    ///
    /// Early data is never enabled here, whatever [`TLSConfig::early_data`]
    /// says: 0-RTT requests are replayable, and the HTTP/3 path has no way yet
    /// to tell a caller which of its requests rode in on it.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::client`].
    pub fn quic_client(&self, store: &X509Store) -> Result<SslContextBuilder, Error> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(Error::tls)?;
        builder.set_cert_store_ref(store);
        self.install_above(TLSVersion::V1_3, &mut builder)?;
        Self::disable_early_data(&mut builder);

        builder.set_verify(SslVerifyMode::PEER);
        Ok(builder)
    }

    /// Builds the TLS context a QUIC server uses.
    ///
    /// No ALPN callback is installed: `quiche` installs its own, selecting
    /// from the list [`QUICConfig::quiche`] gives it. Peer certificates are
    /// not requested, since HTTP/3 clients do not present them.
    ///
    /// [`QUICConfig::quiche`]: crate::versions::quic::QUICConfig::quiche
    ///
    /// Early data is never enabled here, whatever [`TLSConfig::early_data`]
    /// says. A 0-RTT request can be replayed by anyone who captured it, which
    /// is only safe when the handler can see that it arrived early (RFC 8470,
    /// RFC 9114 §10.9) — and the QUIC stack does not hand its TLS session out
    /// for [`Security::early_data`] to be read from. Accepting early data that
    /// then reports itself as ordinary data would make every replay look
    /// legitimate, so it is refused until it can be reported.
    ///
    /// `tickets` is as for [`TLSConfig::server`], and matters more here: the
    /// QUIC stack builds one context per endpoint, so without shared keys a
    /// client that `SO_REUSEPORT` routes to another worker cannot resume.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::server`].
    pub fn quic_server(&self, identity: &Identity, ech: Option<&ECHKeys>, tickets: Option<&std::sync::Arc<TicketKeys>>) -> Result<SslContextBuilder, Error> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(Error::tls)?;
        self.check_key(&identity.private_key()?)?;
        identity.install(&mut builder)?;
        self.install_above(TLSVersion::V1_3, &mut builder)?;
        Self::disable_early_data(&mut builder);
        builder.set_verify(SslVerifyMode::NONE);

        if let Some(tickets) = tickets {
            tickets.install(&mut builder)?;
        }

        if let Some(ech) = ech {
            ech.install(&builder)?;
        }

        Ok(builder)
    }
}

/// One session ticket key: the name a ticket carries in the clear, and the
/// keys that seal it.
///
/// Tickets are sealed the way BoringSSL seals its own (RFC 5077 §4's
/// recommended layout): the 16-octet name, a fresh 16-octet IV, the session
/// encrypted with AES-CBC, and an HMAC-SHA256 over all of it. The keys here
/// are 256-bit for both, rather than BoringSSL's built-in 128-bit AES key.
/// The key material is wiped when the key is dropped.
pub struct TicketKey {
    /// The name a ticket sealed with this key starts with, which is how the
    /// key is found again when the ticket comes back.
    pub name: [u8; TicketKey::NAME_LEN],
    /// The HMAC-SHA256 key.
    pub hmac_key: [u8; 32],
    /// The AES-256-CBC key.
    pub aes_key: [u8; 32],
    /// When the key was made, which is what its rotation is counted from.
    pub created: std::time::Instant,
}

impl TicketKey {
    /// How long a key name is: BoringSSL's `SSL_TICKET_KEY_NAME_LEN`.
    pub const NAME_LEN: usize = 16;
    /// How long the IV in front of a ticket is: AES-CBC's block.
    pub const IV_LEN: usize = 16;

    /// A key of fresh random octets, made at `now`.
    pub fn generate(now: std::time::Instant) -> Self {
        let mut key = Self { name: [0; Self::NAME_LEN], hmac_key: [0; 32], aes_key: [0; 32], created: now };

        // RAND_bytes cannot fail in BoringSSL: it aborts the process rather
        // than hand out weak randomness.
        unsafe {
            boring_sys::RAND_bytes(key.name.as_mut_ptr(), key.name.len());
            boring_sys::RAND_bytes(key.hmac_key.as_mut_ptr(), key.hmac_key.len());
            boring_sys::RAND_bytes(key.aes_key.as_mut_ptr(), key.aes_key.len());
        }

        key
    }

    /// How long ago, from `now`, the key was made.
    pub fn age(&self, now: std::time::Instant) -> std::time::Duration {
        now.saturating_duration_since(self.created)
    }

    /// Sets up the cipher and MAC contexts BoringSSL hands a ticket key
    /// callback, to seal (`encrypt`) or open a ticket with this key.
    ///
    /// Returns whether BoringSSL accepted both.
    ///
    /// # Safety
    ///
    /// `iv` must point to [`TicketKey::IV_LEN`] readable octets, and `cipher`
    /// and `hmac` must be the initialised contexts BoringSSL passed to the
    /// callback.
    pub unsafe fn initialise(&self, iv: *const u8, cipher: *mut boring_sys::EVP_CIPHER_CTX, hmac: *mut boring_sys::HMAC_CTX, encrypt: bool) -> bool {
        unsafe {
            boring_sys::HMAC_Init_ex(hmac, self.hmac_key.as_ptr().cast(), self.hmac_key.len(), boring_sys::EVP_sha256(), std::ptr::null_mut()) == 1
                && boring_sys::EVP_CipherInit_ex(cipher, boring_sys::EVP_aes_256_cbc(), std::ptr::null_mut(), self.aes_key.as_ptr(), iv, i32::from(encrypt)) == 1
        }
    }
}

impl Drop for TicketKey {
    fn drop(&mut self) {
        unsafe {
            boring_sys::OPENSSL_cleanse(self.hmac_key.as_mut_ptr().cast(), self.hmac_key.len());
            boring_sys::OPENSSL_cleanse(self.aes_key.as_mut_ptr().cast(), self.aes_key.len());
        }
    }
}

/// The two keys a [`TicketKeys`] holds at any moment.
#[derive(Default)]
pub struct TicketKeyring {
    /// The key new tickets are sealed with.
    pub current: Option<TicketKey>,
    /// The key before it, which still opens tickets until it expires.
    pub previous: Option<TicketKey>,
}

impl TicketKeyring {
    /// Brings the keyring up to date at `now`.
    ///
    /// The current key is replaced once it is `rotation` old, and kept as the
    /// previous key; the previous key is dropped once it is twice `rotation`
    /// old. So a ticket is issued under a key for at most one period and
    /// opens for at most two — BoringSSL's own scheme for its built-in keys.
    pub fn rotate(&mut self, now: std::time::Instant, rotation: std::time::Duration) {
        if self.current.as_ref().is_none_or(|key| key.age(now) >= rotation) {
            self.previous = self.current.take();
            self.current = Some(TicketKey::generate(now));
        }

        if self.previous.as_ref().is_some_and(|key| key.age(now) >= rotation.saturating_mul(2)) {
            self.previous = None;
        }
    }
}

/// Session ticket keys shared by every TLS context they are installed on.
///
/// Each BoringSSL context otherwise seals tickets with keys of its own, so a
/// ticket one context issued is one another context cannot open. That is
/// what happens to a server whose workers each build a context — as every
/// QUIC endpoint does — and whose clients the kernel spreads between them:
/// resumption works only when a client lands on the worker it came from.
/// Installing one `TicketKeys` on every context makes them seal and open
/// tickets alike.
///
/// The keys are made on first use and rotated every
/// [`TicketKeys::rotation`], as BoringSSL rotates its own (every 48 hours by
/// default); a fixed key installed with `SSL_CTX_set_tlsext_ticket_keys`
/// would instead never rotate, and one stolen key would open every ticket the
/// server ever issued (and, before TLS 1.3, decrypt every session resumed
/// with one). Nothing is ever written anywhere: the keys live only in this
/// process, so a restart starts afresh.
pub struct TicketKeys {
    rotation: std::time::Duration,
    keyring: std::sync::Mutex<TicketKeyring>,
}

impl TicketKeys {
    /// The default rotation period, in seconds: BoringSSL's
    /// `SSL_DEFAULT_TICKET_KEY_ROTATION_INTERVAL`, 48 hours.
    pub const ROTATION: f64 = 2.0 * 24.0 * 60.0 * 60.0;

    /// A set of keys rotated every `rotation` seconds.
    ///
    /// Zero, a negative or a non-finite `rotation` takes
    /// [`TicketKeys::ROTATION`]: a key that is never rotated is exactly what
    /// this exists to avoid.
    pub fn new(rotation: f64) -> std::sync::Arc<Self> {
        let rotation = crate::helpers::sync::Timeout::duration(rotation).unwrap_or(std::time::Duration::from_secs_f64(Self::ROTATION));
        std::sync::Arc::new(Self { rotation, keyring: std::sync::Mutex::new(TicketKeyring::default()) })
    }

    /// How long a key seals new tickets before the next one takes over.
    pub fn rotation(&self) -> std::time::Duration {
        self.rotation
    }

    /// The name of the key new tickets would be sealed with at `now`.
    pub fn current(&self, now: std::time::Instant) -> [u8; TicketKey::NAME_LEN] {
        let mut keyring = crate::helpers::sync::Lock::on(&self.keyring);
        keyring.rotate(now, self.rotation);
        keyring.current.as_ref().map_or([0; TicketKey::NAME_LEN], |key| key.name)
    }

    /// The `SSL_CTX` ex-data slot a context's keys are kept in.
    ///
    /// Allocated once per process, the first time it is asked for. `None`
    /// when BoringSSL had no slot to give.
    pub fn index() -> Option<boring::ex_data::Index<boring::ssl::SslContext, std::sync::Arc<TicketKeys>>> {
        static INDEX: std::sync::OnceLock<Option<boring::ex_data::Index<boring::ssl::SslContext, std::sync::Arc<TicketKeys>>>> = std::sync::OnceLock::new();
        *INDEX.get_or_init(|| boring::ssl::SslContext::new_ex_index().ok())
    }

    /// Makes a context seal and open its session tickets with these keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL has no ex-data slot to keep the
    /// keys in.
    pub fn install(self: &std::sync::Arc<Self>, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let index = Self::index().ok_or_else(|| Error::TLS("no ex-data slot for the session ticket keys".into()))?;
        builder.replace_ex_data(index, std::sync::Arc::clone(self));
        unsafe { boring_sys::SSL_CTX_set_tlsext_ticket_key_cb(builder.as_ptr(), Some(Self::callback)) };
        Ok(())
    }

    /// Answers one call of BoringSSL's ticket key callback.
    ///
    /// Sealing (`encrypt`) writes the current key's name and a fresh IV, and
    /// returns 1, or -1 when the contexts cannot be set up. Opening looks the
    /// name up and returns 1 for the current key, 2 for the previous one —
    /// which asks BoringSSL to issue a fresh ticket under the current key —
    /// 0 for a name that is not known (the ticket is ignored and a full
    /// handshake follows), and -1 when the contexts cannot be set up.
    ///
    /// # Safety
    ///
    /// The pointers must be the ones BoringSSL passed to the callback:
    /// `key_name` [`TicketKey::NAME_LEN`] octets, and `iv` at least
    /// [`TicketKey::IV_LEN`], both writable when sealing.
    pub unsafe fn answer(&self, key_name: *mut u8, iv: *mut u8, cipher: *mut boring_sys::EVP_CIPHER_CTX, hmac: *mut boring_sys::HMAC_CTX, encrypt: bool) -> i32 {
        let mut keyring = crate::helpers::sync::Lock::on(&self.keyring);
        keyring.rotate(std::time::Instant::now(), self.rotation);

        if encrypt {
            let Some(key) = keyring.current.as_ref() else {
                return -1;
            };

            unsafe {
                std::ptr::copy_nonoverlapping(key.name.as_ptr(), key_name, TicketKey::NAME_LEN);
                boring_sys::RAND_bytes(iv, TicketKey::IV_LEN);
            }

            return if unsafe { key.initialise(iv, cipher, hmac, true) } { 1 } else { -1 };
        }

        let name = unsafe { std::slice::from_raw_parts(key_name, TicketKey::NAME_LEN) };

        let (key, renew) = match (&keyring.current, &keyring.previous) {
            (Some(key), _) if key.name == name => (key, false),
            (_, Some(key)) if key.name == name => (key, true),
            _ => return 0,
        };

        match unsafe { key.initialise(iv, cipher, hmac, false) } {
            true if renew => 2,
            true => 1,
            false => -1,
        }
    }

    /// The ticket key callback [`TicketKeys::install`] gives a context.
    ///
    /// Finds the keys through the context the connection was made from, and
    /// hands over to [`TicketKeys::answer`]. A context with no keys in its
    /// slot fails the handshake (-1) rather than seal anything with keys it
    /// does not have.
    ///
    /// # Safety
    ///
    /// Called only by BoringSSL, with the arguments its
    /// `SSL_CTX_set_tlsext_ticket_key_cb` documents.
    pub unsafe extern "C" fn callback(ssl: *mut boring_sys::SSL, key_name: *mut u8, iv: *mut u8, cipher: *mut boring_sys::EVP_CIPHER_CTX, hmac: *mut boring_sys::HMAC_CTX, encrypt: std::os::raw::c_int) -> std::os::raw::c_int {
        let Some(index) = Self::index() else {
            return -1;
        };

        let ssl = unsafe { boring::ssl::SslRef::from_ptr(ssl) };
        match ssl.ssl_context().ex_data(index) {
            Some(keys) => unsafe { keys.answer(key_name, iv, cipher, hmac, encrypt != 0) },
            None => -1,
        }
    }
}

/// Certificate compression with zlib, as RFC 8879 assigns it.
///
/// Works in both directions, so the one algorithm serves a server, which
/// compresses, and a client, which decompresses. [`TLSConfig::install`]
/// registers it when [`TLSConfig::certificate_compression`] asks for it.
pub struct ZlibCertificateCompressor;

impl CertificateCompressor for ZlibCertificateCompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let mut encoder = flate2::write::ZlibEncoder::new(output, flate2::Compression::default());
        encoder.write_all(input)?;
        encoder.finish()?;
        Ok(())
    }

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let mut decoder = flate2::write::ZlibDecoder::new(output);
        decoder.write_all(input)?;
        decoder.finish()?;
        Ok(())
    }
}

/// A certificate chain and the private key that goes with it.
///
/// Every blob is read in whichever format it turns out to be, so the chain can
/// arrive as one PEM bundle, as one DER certificate per entry, or as a mixture
/// of the two, and the key in PKCS#8, PKCS#1 or SEC1 either way round. Each
/// side reads only the PEM sections that are its own, so a combined file may
/// be given as both the chain and the key.
///
/// Its [`Debug`] form leaves the key out, and the key is wiped from memory
/// when the identity drops, as [`TicketKey`]'s are, so a log line or a freed
/// page does not carry the secret further than it has to go.
#[derive(Clone)]
pub struct Identity {
    /// The chain, leaf first, then whatever intermediates are needed.
    pub certificates: Vec<Vec<u8>>,
    /// The private key.
    pub key: Vec<u8>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity").field("certificates", &self.certificates).field("key", &"[redacted]").finish()
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        Secret::cleanse(&mut self.key);
    }
}

/// Wiping secret bytes before their memory is given back.
pub struct Secret;

impl Secret {
    /// Overwrites `bytes` with zeroes in a way the compiler may not optimise
    /// out, as BoringSSL's `OPENSSL_cleanse` promises.
    pub fn cleanse(bytes: &mut [u8]) {
        unsafe { boring_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len()) };
    }
}

impl Identity {
    /// An identity from a certificate chain and a private key.
    ///
    /// Nothing is parsed here; a malformed chain or key surfaces when a
    /// context is built from it.
    pub fn new(certificates: Vec<Vec<u8>>, key: Vec<u8>) -> Self {
        Self { certificates, key }
    }

    /// An identity from a PKCS#12 archive, as `.p12` and `.pfx` files carry.
    ///
    /// One archive holds the leaf, its chain and the key together under a
    /// single passphrase; pass `""` for an archive protected by none. Unlike
    /// [`Identity::new`], everything is parsed here, and kept as DER
    /// afterwards, so the passphrase is not retained.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the archive will not parse, the passphrase
    /// does not open it, it carries no certificate for its key, or its
    /// contents will not re-encode.
    pub fn from_pkcs12(raw: &[u8], passphrase: &str) -> Result<Self, Error> {
        let archive = Pkcs12::from_der(raw).map_err(Error::tls)?;
        let passphrase = std::ffi::CString::new(passphrase).map_err(Error::tls)?;

        let mut key = std::ptr::null_mut();
        let mut leaf = std::ptr::null_mut();
        let mut rest = std::ptr::null_mut();

        let opened = unsafe { boring_sys::PKCS12_parse(archive.as_ptr(), passphrase.as_ptr(), &mut key, &mut leaf, &mut rest) };

        let key = (!key.is_null()).then(|| unsafe { PKey::<Private>::from_ptr(key) });
        let leaf = (!leaf.is_null()).then(|| unsafe { X509::from_ptr(leaf) });
        let rest = (!rest.is_null()).then(|| unsafe { Stack::<X509>::from_ptr(rest) });

        if opened != 1 {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        let (Some(key), Some(leaf)) = (key, leaf) else {
            return Err(Error::TLS("the PKCS#12 archive carries no certificate for its key".into()));
        };

        let mut certificates = vec![leaf.to_der().map_err(Error::tls)?];

        for extra in rest.into_iter().flatten() {
            certificates.push(extra.to_der().map_err(Error::tls)?);
        }

        Ok(Self { certificates, key: key.private_key_to_der_pkcs8().map_err(Error::tls)? })
    }

    /// The chain as parsed certificates, leaf first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse.
    pub fn chain(&self) -> Result<Vec<X509>, Error> {
        Format::certificate_list(&self.certificates)
    }

    /// The private key, parsed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the key will not parse.
    pub fn private_key(&self) -> Result<PKey<Private>, Error> {
        Format::private_key(&self.key)
    }

    /// Gives a context the chain and key to serve.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the identity carries no certificate, when a
    /// certificate or the key will not parse, or when BoringSSL rejects them.
    pub fn install(&self, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let mut chain = self.chain()?.into_iter();
        let leaf = chain.next().ok_or_else(|| Error::TLS("identity has no certificate".into()))?;
        builder.set_certificate(&leaf).map_err(Error::tls)?;

        for extra in chain {
            builder.add_extra_chain_cert(extra).map_err(Error::tls)?;
        }

        let key = self.private_key()?;
        builder.set_private_key(&key).map_err(Error::tls)?;
        Ok(())
    }
}

/// One ECH configuration, as far as a client needs to read it.
///
/// The public key and cipher suites stay in the raw config that BoringSSL is
/// given; only the fields a caller might want to inspect are lifted out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ECHConfig {
    /// The config version; always [`ECHConfig::VERSION`] here.
    pub version: u16,
    /// The name that appears in the outer, visible handshake.
    pub public_name: String,
    /// The length the real server name is padded to, so its size leaks nothing.
    pub maximum_name_length: u8,
}

impl ECHConfig {
    /// The ECHConfig version this crate understands.
    pub const VERSION: u16 = 0xfe0d;
}

/// A list of ECH configurations, as published for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ECHConfigList {
    /// The configurations of a version this crate understands.
    pub configs: Vec<ECHConfig>,
}

impl ECHConfigList {
    /// Parses a published `ECHConfigList`.
    ///
    /// Configurations of other versions are skipped rather than rejected,
    /// since a list is expected to carry several.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the list is too short, its declared length
    /// disagrees with its contents, a config runs past the end, or nothing in
    /// it is of a supported version.
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() < 2 {
            return Err(Error::TLS("ECHConfigList is too short".into()));
        }

        let declared = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        let body = &raw[2..];
        if declared != body.len() {
            return Err(Error::TLS("ECHConfigList length does not match its contents".into()));
        }

        let mut configs = Vec::new();
        let mut offset = 0;

        while offset + 4 <= body.len() {
            let version = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let size = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;

            let contents = body
                .get(offset..offset + size)
                .ok_or_else(|| Error::TLS("an ECHConfig runs past the list".into()))?;

            if version == ECHConfig::VERSION {
                configs.push(Self::contents(contents)?);
            }

            offset += size;
        }

        if configs.is_empty() {
            return Err(Error::TLS("ECHConfigList carries no supported ECHConfig".into()));
        }

        Ok(Self { configs })
    }

    /// Reads the fields this crate needs out of one ECHConfig's contents.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the config is too short or any of its
    /// length-prefixed parts runs past the end.
    pub fn contents(raw: &[u8]) -> Result<ECHConfig, Error> {
        if raw.len() < 5 {
            return Err(Error::TLS("ECHConfig is too short".into()));
        }

        let key_length = u16::from_be_bytes([raw[3], raw[4]]) as usize;
        let mut offset = 5 + key_length;

        let cipher_length = raw
            .get(offset..offset + 2)
            .map(|slice| u16::from_be_bytes([slice[0], slice[1]]) as usize)
            .ok_or_else(|| Error::TLS("ECHConfig ends inside its cipher suites".into()))?;
        offset += 2 + cipher_length;

        let maximum_name_length = *raw.get(offset).ok_or_else(|| Error::TLS("ECHConfig has no maximum name length".into()))?;
        offset += 1;

        let name_length = *raw.get(offset).ok_or_else(|| Error::TLS("ECHConfig has no public name".into()))? as usize;
        offset += 1;

        let name = raw
            .get(offset..offset + name_length)
            .ok_or_else(|| Error::TLS("ECHConfig public name runs past the config".into()))?;

        Ok(ECHConfig {
            version: ECHConfig::VERSION,
            public_name: String::from_utf8_lossy(name).into_owned(),
            maximum_name_length,
        })
    }
}

/// A server's ECH key pair, and the config that publishes its public half.
///
/// The config is what a client needs in order to encrypt its ClientHello; the
/// private key is what the server decrypts it with. Publish
/// [`ECHKeys::config_list`] where clients can reach it.
///
/// Like [`Identity`], its [`Debug`] form leaves the private key out and the
/// key is wiped from memory when the keys drop.
#[derive(Clone)]
pub struct ECHKeys {
    /// One ECHConfig: version(2) || length(2) || contents.
    pub config: Vec<u8>,
    /// The raw X25519 HPKE private key (32 bytes).
    pub private_key: Vec<u8>,
}

impl std::fmt::Debug for ECHKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ECHKeys").field("config", &self.config).field("private_key", &"[redacted]").finish()
    }
}

impl Drop for ECHKeys {
    fn drop(&mut self) {
        Secret::cleanse(&mut self.private_key);
    }
}

impl ECHKeys {
    /// The KEM identifier written into the config: X25519 with HKDF-SHA256.
    pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
    /// The KDF identifier written into the config: HKDF-SHA256.
    pub const KDF_HKDF_SHA256: u16 = 0x0001;
    /// The AEAD identifier written into the config: AES-128-GCM.
    pub const AEAD_AES_128_GCM: u16 = 0x0001;

    /// The name length clients pad to, so the real name's size leaks nothing.
    pub const MAXIMUM_NAME_LENGTH: u8 = 64;

    /// The longest `public_name` an ECHConfig can carry.
    ///
    /// The name is written behind a one-octet length, so nothing longer can be
    /// described at all.
    pub const MAXIMUM_PUBLIC_NAME: usize = u8::MAX as usize;

    /// Generates a fresh X25519 key pair and the config that publishes it.
    ///
    /// `public_name` is what a watcher sees instead of the real server name,
    /// and must be a name the server can present a certificate for, since a
    /// client that fails ECH falls back to it. `config_id` lets a server tell
    /// its own configs apart while rotating them.
    ///
    /// # Errors
    ///
    /// As [`ECHKeys::encode`].
    pub fn generate(public_name: &str, config_id: u8) -> Result<Self, Error> {
        let mut public = [0u8; 32];
        let mut private = [0u8; 32];
        unsafe { boring_sys::X25519_keypair(public.as_mut_ptr(), private.as_mut_ptr()) };

        let keys = Self::encode(public_name, config_id, &public).map(|config| Self { config, private_key: private.to_vec() });
        Secret::cleanse(&mut private);
        keys
    }

    /// Builds one ECHConfig around a public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when `public_name` is longer than
    /// [`ECHKeys::MAXIMUM_PUBLIC_NAME`], or when `public_key`, or the config
    /// as a whole once published in a list, is longer than a two-octet length
    /// can describe. None of these fits its length prefix, and a config
    /// that silently carried a truncated one would be misread by every
    /// client — a truncated name, for one, names a host the server cannot
    /// present a certificate for, which is exactly where a client that fails
    /// ECH falls back to.
    pub fn encode(public_name: &str, config_id: u8, public_key: &[u8]) -> Result<Vec<u8>, Error> {
        if public_name.len() > Self::MAXIMUM_PUBLIC_NAME {
            return Err(Error::TLS(format!("an ECH public name of {} octets does not fit its length prefix", public_name.len())));
        }

        let Ok(key_length) = u16::try_from(public_key.len()) else {
            return Err(Error::TLS(format!("an ECH public key of {} octets does not fit its length prefix", public_key.len())));
        };

        let mut contents = Vec::new();
        contents.push(config_id);
        contents.extend_from_slice(&Self::KEM_X25519_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&key_length.to_be_bytes());
        contents.extend_from_slice(public_key);
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&Self::KDF_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&Self::AEAD_AES_128_GCM.to_be_bytes());
        contents.push(Self::MAXIMUM_NAME_LENGTH);
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes());

        // The config is published inside an ECHConfigList, whose own two-octet
        // length has to cover this config's four-octet header as well.
        let Some(contents_length) = u16::try_from(contents.len()).ok().filter(|length| *length <= u16::MAX - 4) else {
            return Err(Error::TLS(format!("an ECHConfig of {} octets does not fit its length prefix", contents.len())));
        };

        let mut config = ECHConfig::VERSION.to_be_bytes().to_vec();
        config.extend_from_slice(&contents_length.to_be_bytes());
        config.extend_from_slice(&contents);
        Ok(config)
    }

    /// The config wrapped as a one-entry `ECHConfigList`, ready to publish.
    ///
    /// This is what a client puts in [`ClientConfig::ech`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when [`ECHKeys::config`] is longer than the
    /// list's two-octet length can describe. [`ECHKeys::encode`] never builds
    /// such a config, but the field is public, and a length cut down to 16
    /// bits would publish a list every client misreads.
    ///
    /// [`ClientConfig::ech`]: crate::api::client::ClientConfig::ech
    pub fn config_list(&self) -> Result<Vec<u8>, Error> {
        let Ok(length) = u16::try_from(self.config.len()) else {
            return Err(Error::Invalid(format!("an ECHConfig of {} octets does not fit an ECHConfigList", self.config.len())));
        };

        let mut list = length.to_be_bytes().to_vec();
        list.extend_from_slice(&self.config);
        Ok(list)
    }

    /// Installs the keys on a context, so the server can decrypt an inner
    /// ClientHello.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL rejects the key or the config.
    pub fn install(&self, builder: &SslContextBuilder) -> Result<(), Error> {
        // boring's dhkem_p256_sha256 is misnamed: it initialises the key with
        // EVP_hpke_x25519_hkdf_sha256, matching KEM_X25519_HKDF_SHA256.
        let key = HpkeKey::dhkem_p256_sha256(&self.private_key).map_err(Error::tls)?;
        let mut keys = SslEchKeys::builder().map_err(Error::tls)?;
        keys.add_key(true, &self.config, key).map_err(Error::tls)?;
        builder.set_ech_keys(&keys.build()).map_err(Error::tls)?;
        Ok(())
    }
}

/// Whether ECH was actually used on a completed handshake.
///
/// A handshake can succeed with ECH rejected, having fallen back to the public
/// name — in which case the real server name travelled in the clear. Check
/// this where that matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ECHStatus {
    /// Whether the server accepted the encrypted ClientHello.
    pub accepted: bool,
}

impl ECHStatus {
    /// Reads the status off a completed handshake.
    pub fn of(ssl: &boring::ssl::SslRef) -> Self {
        Self { accepted: ssl.ech_accepted() }
    }

    /// Whether the server name was in fact encrypted.
    pub fn succeeded(&self) -> bool {
        self.accepted
    }
}

