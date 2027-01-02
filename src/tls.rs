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

#[cfg(feature = "tls")]
use std::io::Write;

#[cfg(feature = "tls")]
use boring::hpke::HpkeKey;
#[cfg(feature = "tls")]
use boring::pkcs12::Pkcs12;
#[cfg(feature = "tls")]
use boring::pkey::{PKey, Private};
#[cfg(feature = "tls")]
use boring::ssl::{
    AlpnError, CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor, SslConnector, SslContextBuilder, SslEchKeys, SslMethod, SslOptions,
    SslVerifyMode, SslVersion,
};
#[cfg(feature = "tls")]
use boring::x509::X509;
#[cfg(feature = "tls")]
use boring::x509::store::{X509Store, X509StoreBuilder};
#[cfg(feature = "tls")]
use foreign_types::ForeignTypeRef;

use crate::errors::Error;
use crate::types::Message;
#[cfg(feature = "tls")]
use crate::types::{ALPN, Version};

/// What a secure port accepts TLS connections with.
///
/// BoringSSL's acceptor with the `tls` feature. Without it no acceptor can be
/// built, and this is a type with no values, so a port that would need one
/// cannot be made and the code that would use one is never reached.
#[cfg(feature = "tls")]
pub type Acceptor = SslAcceptor;

/// What a secure port accepts TLS connections with.
///
/// BoringSSL's acceptor with the `tls` feature. Without it no acceptor can be
/// built, and this is a type with no values, so a port that would need one
/// cannot be made and the code that would use one is never reached.
#[cfg(not(feature = "tls"))]
#[derive(Debug)]
pub enum Acceptor {}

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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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

    /// The certificate the peer presented and the handshake verified, DER,
    /// leaf only; absent when it presented none.
    ///
    /// On a server this is the client certificate of mutual TLS, present
    /// only when [`ClientAuth`] asked for one and the client sent one that
    /// verified; on a client it is the server's certificate. Shared, not
    /// copied, between the messages of one connection.
    pub peer_certificate: Option<std::sync::Arc<[u8]>>,
}

impl Security {
    /// Reads the transport facts off a completed handshake.
    ///
    /// The counterpart of [`ALPN::negotiated`]: that reads back which HTTP
    /// version was chosen, this reads back everything else the handshake
    /// settled — the TLS version, named group and cipher suite as their wire
    /// codes, and whether the peer's first flight was accepted as early data. A
    /// code the session does not report is left absent rather than guessed at.
    #[cfg(feature = "tls")]
    pub fn of(ssl: &boring::ssl::SslRef) -> Self {
        let tls_version = match ssl.version2() {
            Some(SslVersion::TLS1_3) => Some(TLSVersion::V1_3),
            Some(SslVersion::TLS1_2) => Some(TLSVersion::V1_2),
            _ => None,
        };

        // SAFETY: `ssl` is a live connection for the length of the call, and
        // `SSL_early_data_accepted` only reads it. `boring` has no safe way
        // to ask this.
        let early_data = unsafe { boring_sys::SSL_early_data_accepted(ssl.as_ptr()) } != 0;

        Self {
            secure: true,
            early_data,

            tls: true,
            tls_version,
            tls_group: ssl.curve().filter(|group| *group != 0).map(TLSGroup),
            tls_cipher: ssl.current_cipher().map(|cipher| TLSCipher(cipher.protocol_id())),
            peer_certificate: ssl.peer_certificate().and_then(|certificate| certificate.to_der().ok()).map(std::sync::Arc::from),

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
        Self { secure: true, tls: true, tls_version: Some(TLSVersion::V1_3), quic: true, quic_version: version, ..Self::default() }
    }

    /// Stamps these facts onto a message the connection has just received.
    ///
    /// Every version's connection does this on the way in, which is how
    /// [`Message::security`] comes to be filled in, and doing it here rather
    /// than assigning the field at each of the three keeps the three from
    /// drifting apart.
    pub fn apply(&self, message: &mut Message) {
        message.security = self.clone();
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
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
    pub fn private_key(raw: &[u8]) -> Result<PKey<Private>, Error> {
        match Self::of(raw) {
            Self::DER => PKey::private_key_from_der(raw).map_err(Error::tls),
            Self::PEM => PKey::private_key_from_pem(raw).map_err(Error::tls),
        }
    }
}

/// The certificates the platform trusts to vouch for a server: the roots a
/// client verifies against when it is given none of its own.
///
/// BoringSSL's own default (`SSL_CTX_set_default_verify_paths`) reads the one
/// file and directory its build was configured with (under `OPENSSLDIR`,
/// usually `/etc/ssl/cert.pem` and `/etc/ssl/certs`). That is not where every
/// platform keeps its roots: macOS keeps them in its keychains, and its
/// `/etc/ssl/cert.pem` lacks roots the keychains trust; Debian and Ubuntu keep
/// them in `/etc/ssl/certs/ca-certificates.crt` and often have no
/// `/etc/ssl/cert.pem` at all. So [`PlatformRoots::load`] finds them itself,
/// the first of these that applies:
///
/// 1. `SSL_CERT_FILE` and `SSL_CERT_DIR`, when either is set, as OpenSSL and
///    BoringSSL users expect ([`PlatformRoots::from_environment`]). Only the
///    locations they name are read, as `rustls-native-certs` does, so a
///    caller who names a store is never handed a wider one.
/// 2. On macOS, the certificates the user, admin and system trust settings
///    trust as roots for TLS servers (`PlatformRoots::keychain`, which exists
///    only on macOS).
/// 3. The first of [`PlatformRoots::FILES`] that exists and every directory of
///    [`PlatformRoots::DIRECTORIES`] that exists ([`PlatformRoots::probe`]):
///    the locations Linux distributions keep their bundles in. On macOS this
///    is the fallback when the keychains yield nothing.
///
/// A store that comes out empty is an error, never a client that trusts
/// nothing (and so fails every handshake with a message about the server's
/// certificate rather than about the missing store).
///
/// Reading the keychains or a bundle takes milliseconds, so a client takes
/// [`PlatformRoots::shared`], loaded once per process.
#[cfg(feature = "tls")]
#[derive(Debug, Clone)]
pub struct PlatformRoots {
    /// The trusted certificates, each once, in the order they were found.
    pub certificates: Vec<X509>,
}

#[cfg(feature = "tls")]
impl PlatformRoots {
    /// The variable naming a bundle file to trust instead of the platform's,
    /// as OpenSSL and BoringSSL read it.
    pub const FILE_VARIABLE: &'static str = "SSL_CERT_FILE";

    /// The variable naming directories of certificates to trust instead of
    /// the platform's, separated as `PATH` is (`:`), as OpenSSL reads it.
    pub const DIRECTORY_VARIABLE: &'static str = "SSL_CERT_DIR";

    /// The bundle files [`PlatformRoots::probe`] looks for, most likely
    /// first; the first that exists is read.
    ///
    /// The Linux list of `openssl-probe` (which `rustls-native-certs` and the
    /// `native-tls` crates use), which also covers Go's
    /// (`crypto/x509/root_linux.go`): Debian, Ubuntu, Gentoo and Arch;
    /// Fedora and RHEL 7 and later; RHEL 6; openSUSE; OpenELEC; Alpine, the
    /// BSDs and macOS; Entware; and an older Debian name.
    pub const FILES: [&'static str; 8] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/ssl/cert.pem",
        "/opt/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/certs/cacert.pem",
    ];

    /// The directories [`PlatformRoots::probe`] reads every certificate of,
    /// as Go and `openssl-probe` do: OpenSSL's usual `CApath`, and Fedora's
    /// and RHEL's.
    pub const DIRECTORIES: [&'static str; 2] = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

    /// The platform's roots, loaded on the first call and shared by every
    /// call after it.
    ///
    /// A failed load is not kept, so a later call tries again. A change to
    /// `SSL_CERT_FILE`, `SSL_CERT_DIR` or the platform's store after the
    /// first successful load is not seen until the process restarts.
    ///
    /// # Errors
    ///
    /// As [`PlatformRoots::load`].
    pub fn shared() -> Result<&'static Self, Error> {
        static ROOTS: std::sync::OnceLock<PlatformRoots> = std::sync::OnceLock::new();
        // Callers that arrive while the roots are being loaded wait for them
        // rather than load them again.
        static LOADING: std::sync::Mutex<()> = std::sync::Mutex::new(());

        if let Some(roots) = ROOTS.get() {
            return Ok(roots);
        }

        let _loading = crate::helpers::sync::Lock::on(&LOADING);
        if let Some(roots) = ROOTS.get() {
            return Ok(roots);
        }

        let roots = Self::load()?;
        Ok(ROOTS.get_or_init(|| roots))
    }

    /// Loads [`PlatformRoots::shared`] on Tokio's blocking pool, so a task
    /// can wait for it: reading the macOS keychains takes about a tenth of a
    /// second, which would hold up every other task on the thread. Returns
    /// at once when they are loaded.
    ///
    /// # Errors
    ///
    /// As [`PlatformRoots::load`].
    pub async fn ready() -> Result<(), Error> {
        // One task of the many that may dial at once does the waiting on a
        // blocking thread.
        static READY: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

        let load = || async { tokio::task::spawn_blocking(|| Self::shared().map(|_| ())).await.map_err(Error::tls)? };
        READY.get_or_try_init(load).await.map(|_| ())
    }

    /// Loads the platform's roots afresh, in the order the type describes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a location named by `SSL_CERT_FILE` or
    /// `SSL_CERT_DIR` cannot be read, or when no trusted certificate is found
    /// anywhere.
    pub fn load() -> Result<Self, Error> {
        match Self::from_environment()? {
            Some(roots) => Ok(roots),
            None => Self::from_platform(),
        }
    }

    /// The roots `SSL_CERT_FILE` and `SSL_CERT_DIR` name, or `None` when
    /// neither is set (or both are empty).
    ///
    /// # Errors
    ///
    /// As [`PlatformRoots::from_locations`].
    pub fn from_environment() -> Result<Option<Self>, Error> {
        let file = std::env::var_os(Self::FILE_VARIABLE).filter(|value| !value.is_empty());
        let directories = std::env::var_os(Self::DIRECTORY_VARIABLE).filter(|value| !value.is_empty());

        if file.is_none() && directories.is_none() {
            return Ok(None);
        }

        let directories: Vec<std::path::PathBuf> =
            directories.map(|value| std::env::split_paths(&value).filter(|path| !path.as_os_str().is_empty()).collect()).unwrap_or_default();

        Self::from_locations(file.as_deref().map(std::path::Path::new), &directories).map(Some)
    }

    /// The roots of the platform itself, ignoring the environment: the
    /// keychains on macOS, then [`PlatformRoots::probe`] of
    /// [`PlatformRoots::FILES`] and [`PlatformRoots::DIRECTORIES`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when none of them yields a trusted certificate,
    /// saying what each source found wrong.
    pub fn from_platform() -> Result<Self, Error> {
        #[cfg(target_os = "macos")]
        {
            match Self::keychain() {
                Ok(roots) => Ok(roots),
                Err(keychain) => Self::probe(&Self::FILES, &Self::DIRECTORIES).map_err(|files| Error::TLS(format!("{keychain}; and {files}"))),
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            Self::probe(&Self::FILES, &Self::DIRECTORIES)
        }
    }

    /// The roots in exactly the locations given: every certificate of `file`
    /// and of each directory.
    ///
    /// This is how `SSL_CERT_FILE` and `SSL_CERT_DIR` are read, so a location
    /// named here must exist: a misspelt path is an error rather than a store
    /// that silently lacks it.
    ///
    /// # Errors
    ///
    /// As [`PlatformRoots::read_file`] and [`PlatformRoots::read_directory`],
    /// and [`Error::TLS`] when they hold no certificate between them.
    pub fn from_locations<D: AsRef<std::path::Path>>(file: Option<&std::path::Path>, directories: &[D]) -> Result<Self, Error> {
        let mut certificates = Vec::new();

        if let Some(file) = file {
            certificates.extend(Self::read_file(file).map_err(|err| Error::TLS(format!("{}: {err}", Self::FILE_VARIABLE)))?);
        }
        for directory in directories {
            certificates.extend(Self::read_directory(directory.as_ref()).map_err(|err| Error::TLS(format!("{}: {err}", Self::DIRECTORY_VARIABLE)))?);
        }

        Self::from_certificates(certificates)
            .map_err(|err| Error::TLS(format!("{err} in the locations {} and {} name", Self::FILE_VARIABLE, Self::DIRECTORY_VARIABLE)))
    }

    /// The roots in the first of `files` that exists, and in every one of
    /// `directories` that exists. Locations that do not exist are passed over.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the file found cannot be read or parsed
    /// (as [`PlatformRoots::read_file`]), or when nothing that exists holds a
    /// certificate.
    pub fn probe<F: AsRef<std::path::Path>, D: AsRef<std::path::Path>>(files: &[F], directories: &[D]) -> Result<Self, Error> {
        let mut certificates = Vec::new();

        if let Some(file) = files.iter().map(AsRef::as_ref).find(|file| file.is_file()) {
            certificates.extend(Self::read_file(file)?);
        }
        for directory in directories.iter().map(AsRef::as_ref).filter(|directory| directory.is_dir()) {
            certificates.extend(Self::read_directory(directory)?);
        }

        Self::from_certificates(certificates).map_err(|err| {
            let looked: Vec<String> = files
                .iter()
                .map(|file| file.as_ref().display().to_string())
                .chain(directories.iter().map(|directory| directory.as_ref().display().to_string()))
                .collect();
            Error::TLS(format!("{err} in {}", looked.join(", ")))
        })
    }

    /// Every certificate in one file, DER or a PEM bundle (as
    /// [`Format::certificates`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] naming the file when it cannot be read or holds
    /// no certificate.
    pub fn read_file(file: &std::path::Path) -> Result<Vec<X509>, Error> {
        let raw = std::fs::read(file).map_err(|err| Error::TLS(format!("{} cannot be read: {err}", file.display())))?;
        Format::certificates(&raw).map_err(|err| Error::TLS(format!("{}: {err}", file.display())))
    }

    /// Every certificate in the regular files of one directory, links
    /// followed, the way OpenSSL's `c_rehash` lays one out or any other.
    ///
    /// Not recursive. A file that cannot be read or holds no certificate is
    /// passed over, since such directories commonly hold other files beside
    /// the certificates. On Unix a file reached through several links (the
    /// hash links `c_rehash` makes) is read once.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] naming the directory when it cannot be listed.
    pub fn read_directory(directory: &std::path::Path) -> Result<Vec<X509>, Error> {
        use std::os::unix::fs::MetadataExt;

        let entries = std::fs::read_dir(directory).map_err(|err| Error::TLS(format!("{} cannot be listed: {err}", directory.display())))?;

        let mut certificates = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut paths: Vec<std::path::PathBuf> = entries.filter_map(|entry| entry.ok().map(|entry| entry.path())).collect();
        // Directory order is the file system's; sorting makes the result
        // the same on every machine holding the same files.
        paths.sort();

        for path in paths {
            let Ok(metadata) = std::fs::metadata(&path) else { continue };
            if !metadata.is_file() {
                continue;
            }
            if !seen.insert((metadata.dev(), metadata.ino())) {
                continue;
            }
            if let Ok(found) = Self::read_file(&path) {
                certificates.extend(found);
            }
        }

        Ok(certificates)
    }

    /// The roots given, each kept once (by its DER) in the order first seen.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when `certificates` is empty, since a store that
    /// trusts nothing can only fail.
    pub fn from_certificates(certificates: Vec<X509>) -> Result<Self, Error> {
        let mut seen = std::collections::HashSet::new();
        let mut unique = Vec::with_capacity(certificates.len());

        for certificate in certificates {
            if seen.insert(certificate.to_der().map_err(Error::tls)?) {
                unique.push(certificate);
            }
        }

        if unique.is_empty() {
            return Err(Error::TLS("no trusted root certificate was found".into()));
        }

        Ok(Self { certificates: unique })
    }

    /// The Security framework statuses that mean a trust settings domain
    /// holds nothing: `errSecNoTrustSettings` and `errSecItemNotFound`.
    #[cfg(target_os = "macos")]
    pub const NO_TRUST_SETTINGS: [i32; 2] = [-25263, -25300];

    /// The certificates macOS trusts as roots for TLS servers, from the user,
    /// admin and system trust settings.
    ///
    /// The domains are read as the Security framework evaluates them: the
    /// user's settings for a certificate win over the admin's, which win over
    /// the system's. Within a domain a certificate is a root when its trust
    /// settings are empty (Apple: "always trust this certificate") or their
    /// first entry that applies to the `sslServer` policy says
    /// `TrustRoot` or `TrustAsRoot`; `Deny` excludes it whatever a wider
    /// domain says, and settings only for other policies leave it to the
    /// next domain. This is `rustls-native-certs`' reading, except that a
    /// certificate trusted only for other uses (S/MIME, code signing) is not
    /// taken as trusted for TLS. Constraints on application, host name or
    /// key usage are not applied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when no certificate is trusted, with what the
    /// Security framework reported for each domain it could not read.
    #[cfg(target_os = "macos")]
    pub fn keychain() -> Result<Self, Error> {
        use core_foundation::array::CFArray;
        use core_foundation::base::{CFType, TCFType};
        use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};

        // The decision for each certificate, by its DER: the first domain
        // that decides is the one that counts.
        let mut decided: std::collections::HashMap<Vec<u8>, bool> = std::collections::HashMap::new();
        let mut trusted = Vec::new();
        let mut failures = Vec::new();

        for domain in [Domain::User, Domain::Admin, Domain::System] {
            let settings = TrustSettings::new(domain);
            let certificates = match settings.iter() {
                Ok(certificates) => certificates,
                // A domain with no trust settings at all says nothing.
                Err(err) if Self::NO_TRUST_SETTINGS.contains(&err.code()) => continue,
                // A user or admin domain that cannot be read might hold a
                // Deny a wider domain would overrule, so its failure fails
                // the keychain read, and `from_platform` falls back to the
                // files rather than trusting what it could not check.
                Err(err) if !matches!(domain, Domain::System) => {
                    return Err(Error::TLS(format!("the macOS {domain:?} trust settings cannot be read: {err}")));
                }
                Err(err) => {
                    failures.push(format!("{domain:?} trust settings: {err}"));
                    continue;
                }
            };

            for certificate in certificates {
                let der = certificate.to_der();
                if decided.contains_key(&der) {
                    continue;
                }

                let mut array: core_foundation::array::CFArrayRef = std::ptr::null();
                // `security-framework` cannot tell empty trust settings
                // (always trust) from settings that name only other
                // policies; both read as `None` below.
                //
                // SAFETY: the certificate is a live `SecCertificateRef` held
                // by `certificate` for the call, and `array` is a valid place
                // for the framework to write one owned `CFArrayRef` to.
                let status = unsafe {
                    security_framework_sys::trust_settings::SecTrustSettingsCopyTrustSettings(certificate.as_concrete_TypeRef(), domain.into(), &mut array)
                };
                if status != 0 || array.is_null() {
                    // Not knowing what this domain says of the certificate
                    // must not let a wider domain trust it: it fails closed.
                    failures.push(format!("{domain:?} trust settings of {:?}: status {status}", certificate.subject_summary()));
                    decided.insert(der, false);
                    continue;
                }
                // SAFETY: on success the framework returned a non-null array
                // under the create rule, whose one reference this takes over
                // and releases on drop.
                let empty = unsafe { CFArray::<CFType>::wrap_under_create_rule(array) }.is_empty();

                let decision = if empty {
                    Some(true)
                } else {
                    match settings.tls_trust_settings_for_certificate(&certificate) {
                        Ok(Some(TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot)) => Some(true),
                        Ok(Some(TrustSettingsForCertificate::Deny)) => Some(false),
                        Ok(Some(_) | None) => None,
                        Err(err) => {
                            failures.push(format!("{domain:?} trust settings of {:?}: {err}", certificate.subject_summary()));
                            Some(false)
                        }
                    }
                };

                let Some(decision) = decision else { continue };
                if decision && let Ok(parsed) = X509::from_der(&der) {
                    trusted.push(parsed);
                }
                decided.insert(der, decision);
            }
        }

        Self::from_certificates(trusted).map_err(|err| {
            if failures.is_empty() {
                Error::TLS(format!("{err} in the macOS trust settings"))
            } else {
                Error::TLS(format!("{err} in the macOS trust settings ({})", failures.join("; ")))
            }
        })
    }

    /// A store holding these certificates, ready for
    /// `SslContextBuilder::set_verify_cert_store` or a QUIC context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL refuses the store.
    pub fn store(&self) -> Result<X509Store, Error> {
        let mut store = X509StoreBuilder::new().map_err(Error::tls)?;
        for certificate in &self.certificates {
            store.add_cert(certificate.clone()).map_err(Error::tls)?;
        }
        Ok(store.build())
    }
}

/// A TLS connection over a stream transport, which tells an orderly end from
/// one that was cut off.
///
/// BoringSSL's stream reports the end of the transport as the end of the
/// data whether or not the peer sent its closure alert (RFC 8446 §6.1).
/// Anyone on the path can close the transport and cannot forge the alert, so
/// a reader that takes the end of the data as the end of a message has to
/// know which it was: RFC 9112 §9.8, a response framed by neither length nor
/// chunks "is complete only if a valid closure alert has been received".
/// Here a transport that ends without the alert fails the read with
/// [`UnexpectedEof`], as rustls and OpenSSL 3 do. The octets that arrived are
/// handed over first.
///
/// [`UnexpectedEof`]: std::io::ErrorKind::UnexpectedEof
#[cfg(feature = "tls")]
#[derive(Debug)]
pub struct TLSStream<S>(tokio_boring::SslStream<S>);

#[cfg(feature = "tls")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> TLSStream<S> {
    /// Runs the handshake as a client of `host`, whose certificate is
    /// checked as `config` says; see [`TLSConfig::server_name`] for the name
    /// sent and checked.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the handshake fails.
    pub async fn connect(config: boring::ssl::ConnectConfiguration, host: &str, transport: S) -> Result<Self, Error> {
        tokio_boring::connect(config, TLSConfig::server_name(host), transport).await.map(Self).map_err(Error::tls)
    }

    /// Runs the handshake as a server.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the handshake fails.
    pub async fn accept(acceptor: &Acceptor, transport: S) -> Result<Self, Error> {
        tokio_boring::accept(acceptor, transport).await.map(Self).map_err(Error::tls)
    }

    /// The session, for what the handshake settled.
    pub fn ssl(&self) -> &boring::ssl::SslRef {
        self.0.ssl()
    }

    /// Whether the peer has sent its closure alert.
    pub fn closed_by_peer(&self) -> bool {
        // SAFETY: the session is live for the length of the call, which only
        // reads it. `boring` offers this on its own stream alone, which
        // `tokio_boring` keeps to itself.
        let state = unsafe { boring_sys::SSL_get_shutdown(self.0.ssl().as_ptr()) };
        state & boring_sys::SSL_RECEIVED_SHUTDOWN as std::ffi::c_int != 0
    }
}

#[cfg(feature = "tls")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead for TLSStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let room = buffer.remaining();
        std::task::ready!(std::pin::Pin::new(&mut self.0).poll_read(context, buffer))?;

        if room > 0 && buffer.remaining() == room && !self.closed_by_peer() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the peer closed the transport without a TLS closure alert",
            )));
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tls")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TLSStream<S> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(context, data)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(context)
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
/// encryption and signatures over SHA-256 or longer, ECDSA preferred and RSA
/// accepted, so the defaults serve and reach peers holding either kind of
/// certificate.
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
    /// AES-256-GCM before AES-128-GCM for TLS 1.3, and for TLS 1.2 ECDHE
    /// with AES-GCM, signed with ECDSA or RSA: forward secrecy and an AEAD
    /// always, the larger key first and ECDSA before RSA. The TLS 1.2 suites
    /// are the four RFC 9325 §4.2 recommends, which Mozilla's "intermediate"
    /// profile also carries. ChaCha20-Poly1305, CBC suites, RSA key
    /// transport and static or finite-field Diffie-Hellman are left out.
    ///
    /// The TLS 1.2 suites were ECDHE-ECDSA alone until RSA was admitted for
    /// the reason [`TLSConfig::SIGNATURE_ALGORITHMS`] gives; AES-128-GCM
    /// joined them so a server that offers nothing else is still reached.
    pub const CIPHERS: &'static str = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";

    /// The key exchange groups [`TLSConfig::groups`] stands for when it is
    /// `None`, most preferred first, by the names IANA registers them under.
    ///
    /// Post-quantum groups (hybrids first, then pure ML-KEM) come before the
    /// classical curves they fall back to: X25519, then the NIST curves.
    /// RFC 9325 §4.2.1 says to support X25519 and P-256, and Mozilla's
    /// "intermediate" profile lists X25519 first among the classical groups.
    /// Its place also decides the second key share a client sends beside
    /// `X25519MLKEM768` (BoringSSL adds the first classical group on the
    /// list), so a server without ML-KEM finds the share it most often
    /// prefers instead of asking for another with a HelloRetryRequest.
    /// Not every BoringSSL implements every group here, so the list a context
    /// actually gets is [`TLSConfig::default_groups`].
    pub const GROUPS: [&'static str; 8] =
        ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024", "MLKEM768", "X25519", "secp384r1", "secp256r1"];

    /// The signature algorithms [`TLSConfig::signature_algorithms`] stands
    /// for when it is `None`: ECDSA, the larger curve first, then RSA-PSS and
    /// RSA PKCS#1 v1.5, the longer hash first. Nothing over SHA-1 (RFC 9155,
    /// RFC 9325 §4.5) or MD5.
    ///
    /// RFC 8446 §4.2.3 lets `rsa_pkcs1_*` sign certificates and TLS 1.2
    /// handshakes but never a TLS 1.3 one, and BoringSSL holds to that, so
    /// listing them costs TLS 1.3 nothing. Mozilla's "intermediate" profile
    /// takes `sha256WithRSAEncryption` certificates the same way.
    ///
    /// The list was ECDSA alone. That made a default client fail the
    /// handshake with every server holding an RSA certificate, a large
    /// share of the web, for no gain in security: RSA-PSS and PKCS#1 v1.5
    /// over SHA-256 or longer are what RFC 9325 and Mozilla recommend.
    pub const SIGNATURE_ALGORITHMS: &'static str = "ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha256:rsa_pkcs1_sha512:rsa_pkcs1_sha384:rsa_pkcs1_sha256";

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
    #[cfg(feature = "tls")]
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
                let wanted = [
                    ("secp256r1", Nid::X9_62_PRIME256V1),
                    ("p-256", Nid::X9_62_PRIME256V1),
                    ("secp384r1", Nid::SECP384R1),
                    ("p-384", Nid::SECP384R1),
                    ("secp521r1", Nid::SECP521R1),
                    ("p-521", Nid::SECP521R1),
                ]
                .iter()
                .find(|(name, _)| entry.contains(name))
                .map(|(_, nid)| *nid);

                id == Id::EC && wanted.is_none_or(|nid| curve == Some(nid))
            } else if rsa {
                matches!(id, Id::RSA | Id::RSA_PSS)
            } else if entry.starts_with("ed25519") {
                id == Id::ED25519
            } else {
                true
            }
        });

        if usable { Ok(()) } else { Err(Error::TLS(format!("no signature algorithm in {list:?} can sign with the identity's key"))) }
    }

    /// The configured [`TLSConfig::signature_algorithms`] as TLS
    /// `SignatureScheme` code points, in order.
    ///
    /// A credential carries its own signing preferences in BoringSSL; the
    /// context's list reaches only a certificate set on the context itself,
    /// so every credential is given this list explicitly. Names are matched
    /// against the names the linked BoringSSL gives its algorithms, so an
    /// algorithm it adds is found without a table here; OpenSSL's
    /// `ECDSA+SHA256` form is read as BoringSSL reads it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] for a name the linked BoringSSL does not know,
    /// or an empty list.
    #[cfg(feature = "tls")]
    pub fn signing_algorithms(&self) -> Result<Vec<u16>, Error> {
        let list = self.signature_algorithms.as_deref().unwrap_or(Self::SIGNATURE_ALGORITHMS);
        let mut names = Vec::new();
        for entry in list.split(':').map(str::trim).filter(|entry| !entry.is_empty()) {
            names.push((entry, Self::signature_algorithm_name(entry).ok_or_else(|| Error::TLS(format!("unknown signature algorithm {entry:?}")))?));
        }
        if names.is_empty() {
            return Err(Error::TLS("the signature algorithm list is empty".into()));
        }

        // One pass over every code point, naming each the linked BoringSSL
        // knows; the list is read when a credential is built, not per
        // handshake.
        let mut codes: Vec<Option<u16>> = vec![None; names.len()];
        for code in 0..=u16::MAX {
            // SAFETY: takes a plain integer; the result is null or a static
            // NUL-terminated ASCII string.
            let known = unsafe { boring_sys::SSL_get_signature_algorithm_name(code, 1) };
            if known.is_null() {
                continue;
            }
            // SAFETY: non-null, it points to a static C string.
            let known = unsafe { std::ffi::CStr::from_ptr(known) }.to_bytes();
            for (slot, (_, name)) in codes.iter_mut().zip(&names) {
                if slot.is_none() && known.eq_ignore_ascii_case(name.as_bytes()) {
                    *slot = Some(code);
                }
            }
        }

        let mut algorithms = Vec::with_capacity(names.len());
        for (code, (entry, _)) in codes.into_iter().zip(&names) {
            let code = code.ok_or_else(|| Error::TLS(format!("unknown signature algorithm {entry:?}")))?;
            if !algorithms.contains(&code) {
                algorithms.push(code);
            }
        }
        Ok(algorithms)
    }

    /// The TLS 1.3 name of one [`TLSConfig::signature_algorithms`] entry:
    /// the entry itself, or the name of an OpenSSL `KEY+HASH` entry; `None`
    /// for a `KEY+HASH` pair that names no algorithm.
    pub fn signature_algorithm_name(entry: &str) -> Option<String> {
        let Some((key, hash)) = entry.split_once('+') else {
            return Some(entry.to_owned());
        };

        let hash = hash.trim().to_ascii_lowercase();
        if !matches!(hash.as_str(), "sha1" | "sha256" | "sha384" | "sha512") {
            return None;
        }

        let name = match (key.trim().to_ascii_uppercase().as_str(), hash.as_str()) {
            ("RSA", hash) => format!("rsa_pkcs1_{hash}"),
            ("RSA-PSS" | "PSS", "sha1") => return None,
            ("RSA-PSS" | "PSS", hash) => format!("rsa_pss_rsae_{hash}"),
            ("ECDSA", "sha1") => "ecdsa_sha1".to_owned(),
            ("ECDSA", "sha256") => "ecdsa_secp256r1_sha256".to_owned(),
            ("ECDSA", "sha384") => "ecdsa_secp384r1_sha384".to_owned(),
            ("ECDSA", "sha512") => "ecdsa_secp521r1_sha512".to_owned(),
            _ => return None,
        };
        Some(name)
    }

    /// Whether the linked BoringSSL implements the group it knows as `name`.
    ///
    /// The name is offered alone to a scratch context, the same call a
    /// [`TLSConfig::groups`] list goes through, so a group counts as
    /// implemented exactly when a list naming it would be accepted.
    #[cfg(feature = "tls")]
    pub fn implements_group(name: &str) -> bool {
        SslContextBuilder::new(SslMethod::tls()).is_ok_and(|mut builder| builder.set_curves_list(name).is_ok())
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
    #[cfg(feature = "tls")]
    pub fn default_groups() -> &'static str {
        static GROUPS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

        GROUPS.get_or_init(|| Self::GROUPS.iter().map(|name| Self::group_name(name)).filter(|name| Self::implements_group(name)).collect::<Vec<_>>().join(":"))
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
    #[cfg(feature = "tls")]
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

            // `boring` has no safe call for the TLS 1.3 suites.
            //
            // SAFETY: `tls13` and `flags` are both `tls13.len()` long and
            // outlive the call, which copies them; `builder` is a live
            // context.
            if unsafe { boring_sys::SSL_CTX_set1_tls13_ciphers(builder.as_ptr(), tls13.as_ptr(), flags.as_ptr(), tls13.len()) } != 1 {
                return Err(Error::tls(boring::error::ErrorStack::get()));
            }
        }

        Ok(())
    }

    /// The name a client asks for and checks the certificate against when it
    /// dials `host`: `host` without a trailing root dot.
    ///
    /// `example.com.` names the same host to DNS, but RFC 6066 §3 has SNI
    /// carry the name "without a trailing dot", and no certificate names one
    /// with it.
    pub fn server_name(host: &str) -> &str {
        host.strip_suffix('.').unwrap_or(host)
    }

    /// The BoringSSL constant for a [`TLSVersion`], when it names one.
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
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

        Self::set_early_data(builder, self.early_data);

        if self.certificate_compression {
            builder.add_certificate_compression_algorithm(ZlibCertificateCompressor).map_err(Error::tls)?;
        }

        Ok(())
    }

    /// Turns early data off on a context, whatever [`TLSConfig::install`]
    /// set.
    #[cfg(feature = "tls")]
    pub fn disable_early_data(builder: &mut SslContextBuilder) {
        Self::set_early_data(builder, false);
    }

    /// Turns early data on or off on a context.
    #[cfg(feature = "tls")]
    pub fn set_early_data(builder: &mut SslContextBuilder, enabled: bool) {
        // SAFETY: `builder` is a live context, and the call only sets a flag
        // on it. `boring` has no safe call for this.
        unsafe { boring_sys::SSL_CTX_set_early_data_enabled(builder.as_ptr(), i32::from(enabled)) };
    }

    /// Points a context at the roots it should verify against.
    ///
    /// An empty `roots` trusts the platform's roots
    /// ([`PlatformRoots::shared`]); otherwise only the certificates given are
    /// trusted. Each is DER or PEM, so one PEM bundle of roots is as good as
    /// one blob apiece.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse, the
    /// platform's roots cannot be loaded, or BoringSSL rejects the store.
    #[cfg(feature = "tls")]
    pub fn install_roots(roots: &[Vec<u8>], builder: &mut SslContextBuilder) -> Result<(), Error> {
        builder.set_verify_cert_store(Self::trust_store(roots)?).map_err(Error::tls)?;
        Ok(())
    }

    /// Builds the store of certificates a client trusts.
    ///
    /// An empty `roots` holds the platform's roots
    /// ([`PlatformRoots::shared`], loaded once per process); otherwise only
    /// the certificates given are in it, each DER or PEM. A store is
    /// immutable once built and may be shared by any number of contexts,
    /// which is what lets a client load it once rather than once per dial —
    /// see [`TLSConfig::quic_client`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse or the
    /// platform's roots cannot be loaded (see [`PlatformRoots::load`]).
    #[cfg(feature = "tls")]
    pub fn trust_store(roots: &[Vec<u8>]) -> Result<X509Store, Error> {
        if roots.is_empty() {
            return PlatformRoots::shared()?.store();
        }

        let mut store = X509StoreBuilder::new().map_err(Error::tls)?;
        for root in Format::certificate_list(roots)? {
            store.add_cert(root).map_err(Error::tls)?;
        }

        Ok(store.build())
    }

    /// Builds the TLS configuration a client dials with.
    ///
    /// An empty `roots` uses the platform's trust store; otherwise only the
    /// certificates given are trusted, each in DER or PEM. Certificates are
    /// verified either way.
    ///
    /// `identity` is the certificate and key the client presents when a
    /// server asks for one (mutual TLS, RFC 8446 §4.4.2); `None` presents
    /// nothing, and a server that requires a certificate then fails the
    /// handshake.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL rejects the configuration, a
    /// certificate will not parse, or no configured signature algorithm can
    /// sign with the identity's key.
    #[cfg(feature = "tls")]
    pub fn client(&self, roots: &[Vec<u8>], versions: &[Version], identity: Option<&Identity>) -> Result<SslConnector, Error> {
        Ok(self.client_builder(roots, versions, identity)?.build())
    }

    /// [`TLSConfig::client`], stopped before the context is built, so a
    /// caller can add to it — a session callback, say, as
    /// [`Client`](crate::api::client::Client) does to resume sessions.
    ///
    /// Early data is turned off whatever [`TLSConfig::early_data`] says, for
    /// the reason [`TLSConfig::quic_client`] gives.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::client`].
    #[cfg(feature = "tls")]
    pub fn client_builder(&self, roots: &[Vec<u8>], versions: &[Version], identity: Option<&Identity>) -> Result<boring::ssl::SslConnectorBuilder, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(Error::tls)?;
        builder.set_alpn_protos(&ALPN::wire(versions)).map_err(Error::tls)?;
        Self::install_roots(roots, &mut builder)?;
        self.install(&mut builder)?;
        Self::disable_early_data(&mut builder);

        if let Some(identity) = identity {
            self.check_key(&identity.private_key()?)?;
            identity.install(&mut builder)?;
        }
        Self::read_ahead(&mut builder);

        Ok(builder)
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
    #[cfg(feature = "tls")]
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
    ///
    /// `client_auth` asks clients for a certificate (mutual TLS); see
    /// [`ClientAuth`]. `None` asks for none.
    #[cfg(feature = "tls")]
    pub fn server(
        &self,
        identity: &Identity,
        versions: &[Version],
        ech: Option<&ECHKeys>,
        tickets: Option<&std::sync::Arc<TicketKeys>>,
        client_auth: Option<&ClientAuth>,
    ) -> Result<SslAcceptor, Error> {
        let identities = IdentityStore::new();
        identities.replace(Some(identity), &[], self, client_auth)?;
        self.server_selecting(&identities, versions, ech, tickets, client_auth)
    }

    /// [`TLSConfig::server`], serving whichever identity `identities`
    /// selects for the server name each client asks for.
    ///
    /// The store is consulted on every handshake, so replacing what it holds
    /// ([`IdentityStore::replace`]) changes what new handshakes are served
    /// with, while connections already established keep theirs.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::server`], less the checks of the identities, which
    /// the store made when it took them.
    #[cfg(feature = "tls")]
    pub fn server_selecting(
        &self,
        identities: &std::sync::Arc<IdentityStore>,
        versions: &[Version],
        ech: Option<&ECHKeys>,
        tickets: Option<&std::sync::Arc<TicketKeys>>,
        client_auth: Option<&ClientAuth>,
    ) -> Result<SslAcceptor, Error> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(Error::tls)?;
        identities.install(&mut builder);
        self.install(&mut builder)?;
        Self::read_ahead(&mut builder);

        if let Some(client_auth) = client_auth {
            client_auth.install(&mut builder)?;
        }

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
    /// says: a resumed session could carry 0-RTT, but anyone who captured
    /// the first flight can replay it (RFC 8446 §8, RFC 9001 §9.2), and a
    /// client cannot tell which of its requests are safe to have run twice.
    ///
    /// `identity` is as for [`TLSConfig::client`].
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::client`].
    #[cfg(feature = "tls")]
    pub fn quic_client(&self, store: &X509Store, identity: Option<&Identity>) -> Result<SslContextBuilder, Error> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(Error::tls)?;
        builder.set_cert_store_ref(store);
        self.install_above(TLSVersion::V1_3, &mut builder)?;
        Self::disable_early_data(&mut builder);

        if let Some(identity) = identity {
            self.check_key(&identity.private_key()?)?;
            identity.install(&mut builder)?;
        }

        builder.set_verify(SslVerifyMode::PEER);
        Ok(builder)
    }

    /// Builds the TLS context a QUIC server uses.
    ///
    /// No ALPN callback is installed: `quiche` installs its own, selecting
    /// from the list [`QUICConfig::quiche`] gives it. A client certificate
    /// is asked for only when `client_auth` says so, as over TCP.
    ///
    /// [`QUICConfig::quiche`]: crate::versions::quic::QUICConfig::quiche
    ///
    /// Early data is accepted when [`TLSConfig::early_data`] says so, as over
    /// TCP. A 0-RTT request can be replayed by anyone who captured it, which
    /// is only safe when the handler can see that it arrived early (RFC 8470,
    /// RFC 9114 §10.9): the QUIC driver tells HTTP/3 which streams held
    /// octets taken in during early data, and every message on one reports
    /// [`Security::early_data`].
    ///
    /// The QUIC stack names its early data context as a constant, so whether
    /// a ticket's 0-RTT is compatible with this server's transport
    /// parameters and HTTP/3 settings (RFC 9000 §7.4.1, RFC 9114 §7.2.4.2)
    /// rests on the ticket keys: tickets are sealed with keys made by one
    /// `Server`, whose settings do not change while it runs. Servers that
    /// share ticket keys have to share their limits as well.
    ///
    /// `tickets` is as for [`TLSConfig::server`], and matters more here: the
    /// QUIC stack builds one context per endpoint, so without shared keys a
    /// client that `SO_REUSEPORT` routes to another worker cannot resume.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::server`].
    #[cfg(feature = "tls")]
    pub fn quic_server(
        &self,
        identity: &Identity,
        ech: Option<&ECHKeys>,
        tickets: Option<&std::sync::Arc<TicketKeys>>,
        client_auth: Option<&ClientAuth>,
    ) -> Result<SslContextBuilder, Error> {
        let identities = IdentityStore::new();
        identities.replace(Some(identity), &[], self, client_auth)?;
        self.quic_server_selecting(&identities, ech, tickets, client_auth)
    }

    /// [`TLSConfig::quic_server`], serving whichever identity `identities`
    /// selects, as [`TLSConfig::server_selecting`] does over TCP.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::quic_server`].
    #[cfg(feature = "tls")]
    pub fn quic_server_selecting(
        &self,
        identities: &std::sync::Arc<IdentityStore>,
        ech: Option<&ECHKeys>,
        tickets: Option<&std::sync::Arc<TicketKeys>>,
        client_auth: Option<&ClientAuth>,
    ) -> Result<SslContextBuilder, Error> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(Error::tls)?;
        identities.install(&mut builder);
        self.install_above(TLSVersion::V1_3, &mut builder)?;

        match client_auth {
            Some(client_auth) => client_auth.install(&mut builder)?,
            None => builder.set_verify(SslVerifyMode::NONE),
        }

        if let Some(tickets) = tickets {
            tickets.install(&mut builder)?;
        }

        if let Some(ech) = ech {
            ech.install(&builder)?;
        }

        Ok(builder)
    }
}

/// Whether a server asks the client for a certificate, and what it checks
/// one against: mutual TLS.
///
/// A server holding one of these sends a CertificateRequest (RFC 8446
/// §4.3.2) and verifies whatever certificate comes back against
/// [`ClientAuth::roots`] alone — never the platform store, which trusts
/// every public CA and so would admit anyone who can buy a certificate.
/// A certificate that does not verify fails the handshake. With
/// [`ClientAuth::required`] off, a client that sends no certificate is
/// still served, and the handler tells the two apart through
/// [`Security::peer_certificate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientAuth {
    /// Whether a client that presents no certificate is refused.
    pub required: bool,
    /// The certificates a client certificate must chain to, each DER or
    /// PEM. At least one is needed.
    pub roots: Vec<Vec<u8>>,
}

impl ClientAuth {
    /// The session ID context every server context asking for client
    /// certificates is given.
    ///
    /// BoringSSL refuses to resume a session on a context that verifies
    /// peers unless the context names one, since a session from a context
    /// with other verification rules must not be taken for one of its own.
    /// [`ClientAuth::required`] is part of it, so a session that never
    /// carried a certificate is not resumed where one is required.
    pub fn session_context(&self) -> &'static [u8] {
        if self.required { b"soyokaze/client-auth/required" } else { b"soyokaze/client-auth/optional" }
    }

    /// Sets a server context up to ask for and verify client certificates.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when [`ClientAuth::roots`] is empty or a root
    /// will not parse.
    #[cfg(feature = "tls")]
    pub fn install(&self, builder: &mut SslContextBuilder) -> Result<(), Error> {
        if self.roots.is_empty() {
            return Err(Error::TLS("client authentication needs at least one root to verify client certificates against".into()));
        }

        builder.set_verify_cert_store(TLSConfig::trust_store(&self.roots)?).map_err(Error::tls)?;

        let mode = if self.required { SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT } else { SslVerifyMode::PEER };
        builder.set_verify(mode);
        builder.set_session_id_context(self.session_context()).map_err(Error::tls)?;
        Ok(())
    }
}

/// The TLS sessions a client may resume, kept per origin.
///
/// A client that resumes skips the certificate exchange and, over QUIC, a
/// round trip of the handshake. Each session is handed out once
/// ([`SessionCache::take`]) and never again: RFC 8446 §C.4 asks clients not
/// to reuse a ticket, since the same ticket sent twice lets an observer link
/// the two connections. A server usually sends a fresh ticket on the resumed
/// connection, which takes the old one's place.
///
/// The cache is bounded: [`SessionCache::capacity`] sessions in all, of which
/// at most [`SessionCache::PER_ORIGIN`] for any one origin, the oldest
/// dropped first. Linear scans keep it small and allocation-free past the
/// sessions themselves; the capacity is meant to be tens, not thousands.
///
/// Early data is never sent on a resumed session, whatever the session
/// allows: a client cannot tell which of its requests are safe to have run
/// twice (RFC 8446 §8, RFC 9001 §9.2).
pub struct SessionCache<T> {
    /// The sessions, oldest first, each under the origin it was made for.
    pub entries: std::sync::Mutex<std::collections::VecDeque<(String, T)>>,
    /// The most sessions kept in all. Zero keeps none.
    pub capacity: usize,
}

impl<T> SessionCache<T> {
    /// The most sessions kept for one origin. A TLS 1.3 server commonly
    /// sends two tickets after a handshake; keeping both lets two
    /// connections opened at once both resume.
    pub const PER_ORIGIN: usize = 2;

    /// An empty cache that keeps at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self { entries: std::sync::Mutex::new(std::collections::VecDeque::new()), capacity }
    }

    /// Keeps `session` for `origin`, dropping the origin's oldest past
    /// [`SessionCache::PER_ORIGIN`] and the cache's oldest past
    /// [`SessionCache::capacity`].
    pub fn put(&self, origin: &str, session: T) {
        if self.capacity == 0 {
            return;
        }

        let mut entries = crate::helpers::sync::Lock::on(&self.entries);

        if entries.iter().filter(|(key, _)| key == origin).count() >= Self::PER_ORIGIN
            && let Some(index) = entries.iter().position(|(key, _)| key == origin)
        {
            entries.remove(index);
        }

        while entries.len() >= self.capacity {
            entries.pop_front();
        }

        entries.push_back((origin.to_owned(), session));
    }

    /// Takes the newest session kept for `origin`, which is then gone from
    /// the cache.
    pub fn take(&self, origin: &str) -> Option<T> {
        let mut entries = crate::helpers::sync::Lock::on(&self.entries);
        let index = entries.iter().rposition(|(key, _)| key == origin)?;
        entries.remove(index).map(|(_, session)| session)
    }

    /// Drops every session kept for `origin`.
    pub fn forget(&self, origin: &str) {
        crate::helpers::sync::Lock::on(&self.entries).retain(|(key, _)| key != origin);
    }

    /// Drops every session.
    pub fn clear(&self) {
        crate::helpers::sync::Lock::on(&self.entries).clear();
    }

    /// How many sessions are kept.
    pub fn len(&self) -> usize {
        crate::helpers::sync::Lock::on(&self.entries).len()
    }

    /// Whether no session is kept.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> std::fmt::Debug for SessionCache<T> {
    /// The count and capacity only: a session holds the secret it resumes
    /// with.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SessionCache").field("len", &self.len()).field("capacity", &self.capacity).finish()
    }
}

/// A serialised TLS session, as the QUIC stack hands one out and takes one
/// back.
///
/// It holds the secret the session resumes with, so it is wiped from memory
/// when dropped, as [`Identity`]'s key is, and its `Debug` form shows only
/// its length.
pub struct SessionTicket(pub Vec<u8>);

impl std::fmt::Debug for SessionTicket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "SessionTicket({} octets)", self.0.len())
    }
}

impl Drop for SessionTicket {
    fn drop(&mut self) {
        Secret::cleanse(&mut self.0);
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
    ///
    /// # Panics
    ///
    /// Never in practice: BoringSSL's `RAND_bytes` aborts the process rather
    /// than fail, so `boring` never reports a failure from it. Should that
    /// change, this panics rather than hand out a key of zeroes.
    pub fn generate(now: std::time::Instant) -> Self {
        let mut key = Self { name: [0; Self::NAME_LEN], hmac_key: [0; 32], aes_key: [0; 32], created: now };

        for part in [&mut key.name[..], &mut key.hmac_key[..], &mut key.aes_key[..]] {
            crate::helpers::random::Random::fill(part).expect("the system's source of randomness does not fail");
        }

        key
    }

    /// How long ago, from `now`, the key was made.
    pub fn age(&self, now: std::time::Instant) -> std::time::Duration {
        now.saturating_duration_since(self.created)
    }

    /// Sets up the cipher and MAC contexts BoringSSL hands a ticket key
    /// callback, to seal (`encrypt`) or open a ticket with this key and `iv`.
    ///
    /// Returns whether BoringSSL accepted both.
    #[cfg(feature = "tls")]
    pub fn initialise(
        &self,
        iv: &[u8; TicketKey::IV_LEN],
        cipher: &mut boring::symm::CipherCtxRef,
        hmac: &mut boring::hmac::HmacCtxRef,
        encrypt: bool,
    ) -> bool {
        let aes = boring::symm::Cipher::aes_256_cbc();
        let ciphered = match encrypt {
            true => cipher.init_encrypt(&aes, &self.aes_key, iv),
            false => cipher.init_decrypt(&aes, &self.aes_key, iv),
        };

        ciphered.is_ok() && hmac.init(&self.hmac_key, &boring::hash::MessageDigest::sha256()).is_ok()
    }
}

impl Drop for TicketKey {
    fn drop(&mut self) {
        Secret::cleanse(&mut self.hmac_key);
        Secret::cleanse(&mut self.aes_key);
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

    /// Makes a context seal and open its session tickets with these keys.
    ///
    /// # Errors
    ///
    /// Never, at present; kept fallible so that a context that cannot take
    /// the keys can say so.
    #[cfg(feature = "tls")]
    pub fn install(self: &std::sync::Arc<Self>, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let keys = std::sync::Arc::clone(self);

        // SAFETY: `boring` leaves it to the callback to fill in the key name
        // and IV and set up both contexts, which `TicketKeys::answer` does
        // whenever it reports success.
        unsafe { builder.set_ticket_key_callback(move |_, name, iv, cipher, hmac, encrypt| keys.answer(name, iv, cipher, hmac, encrypt)) };
        Ok(())
    }

    /// Answers one call of BoringSSL's ticket key callback.
    ///
    /// Sealing (`encrypt`) writes the current key's name and a fresh IV and
    /// succeeds, or fails the handshake when the contexts cannot be set up.
    /// Opening looks the name up and succeeds for the current key, asks for
    /// a fresh ticket under the current key for the previous one, falls back
    /// to a full handshake for a name that is not known, and fails the
    /// handshake when the contexts cannot be set up.
    #[cfg(feature = "tls")]
    pub fn answer(
        &self,
        name: &mut [u8; TicketKey::NAME_LEN],
        iv: &mut [u8; TicketKey::IV_LEN],
        cipher: &mut boring::symm::CipherCtxRef,
        hmac: &mut boring::hmac::HmacCtxRef,
        encrypt: bool,
    ) -> boring::ssl::TicketKeyCallbackResult {
        use boring::ssl::TicketKeyCallbackResult as Answer;

        let mut keyring = crate::helpers::sync::Lock::on(&self.keyring);
        keyring.rotate(std::time::Instant::now(), self.rotation);

        let (key, answer) = match encrypt {
            true => {
                let Some(key) = keyring.current.as_ref() else {
                    return Answer::Error;
                };
                *name = key.name;
                if boring::rand::rand_bytes(iv).is_err() {
                    return Answer::Error;
                }
                (key, Answer::Success)
            }
            false => match (&keyring.current, &keyring.previous) {
                (Some(key), _) if key.name == *name => (key, Answer::Success),
                (_, Some(key)) if key.name == *name => (key, Answer::DecryptSuccessRenew),
                _ => return Answer::Noop,
            },
        };

        match key.initialise(iv, cipher, hmac, encrypt) {
            true => answer,
            false => Answer::Error,
        }
    }
}

/// Certificate compression with zlib, as RFC 8879 assigns it.
///
/// Works in both directions, so the one algorithm serves a server, which
/// compresses, and a client, which decompresses. [`TLSConfig::install`]
/// registers it when [`TLSConfig::certificate_compression`] asks for it.
#[cfg(feature = "tls")]
pub struct ZlibCertificateCompressor;

#[cfg(feature = "tls")]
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
    /// A DER-encoded OCSP response for the leaf, stapled to the handshake
    /// of every client that asks for one (RFC 6066 §8, RFC 8446 §4.4.2.1).
    ///
    /// Fetching and renewing it is the caller's job, as is checking that it
    /// is current: a response that has expired is stapled all the same, and
    /// a client that checks will refuse the handshake. Replace it before it
    /// expires with [`Server::reload`](crate::api::server::Server::reload).
    pub ocsp: Option<Vec<u8>>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("certificates", &self.certificates)
            .field("key", &"[redacted]")
            .field("ocsp", &self.ocsp.as_ref().map(Vec::len))
            .finish()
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
    ///
    /// Without the `tls` feature there is no BoringSSL to call, and each
    /// octet is cleared with a volatile write instead, which the compiler
    /// must keep for the same reason.
    pub fn cleanse(bytes: &mut [u8]) {
        #[cfg(feature = "tls")]
        // SAFETY: `bytes` is writable for its whole length, which is what is
        // passed.
        unsafe {
            boring_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len())
        };

        #[cfg(not(feature = "tls"))]
        for byte in bytes.iter_mut() {
            // SAFETY: `byte` is a unique reference into `bytes`, so it is
            // valid, aligned and writable for one `u8`.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

impl Identity {
    /// An identity from a certificate chain and a private key.
    ///
    /// Nothing is parsed here; a malformed chain or key surfaces when a
    /// context is built from it.
    pub fn new(certificates: Vec<Vec<u8>>, key: Vec<u8>) -> Self {
        Self { certificates, key, ocsp: None }
    }

    /// The same identity, stapling `response`; see [`Identity::ocsp`].
    pub fn with_ocsp(mut self, response: Vec<u8>) -> Self {
        self.ocsp = Some(response);
        self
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
    #[cfg(feature = "tls")]
    pub fn from_pkcs12(raw: &[u8], passphrase: &str) -> Result<Self, Error> {
        let parsed = Pkcs12::from_der(raw).and_then(|archive| archive.parse2(passphrase)).map_err(Error::tls)?;

        let (Some(key), Some(leaf)) = (parsed.pkey, parsed.cert) else {
            return Err(Error::TLS("the PKCS#12 archive carries no certificate for its key".into()));
        };
        let rest = parsed.ca;

        let mut certificates = vec![leaf.to_der().map_err(Error::tls)?];

        for extra in rest.into_iter().flatten() {
            certificates.push(extra.to_der().map_err(Error::tls)?);
        }

        Ok(Self { certificates, key: key.private_key_to_der_pkcs8().map_err(Error::tls)?, ocsp: None })
    }

    /// The chain as parsed certificates, leaf first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when a certificate will not parse.
    #[cfg(feature = "tls")]
    pub fn chain(&self) -> Result<Vec<X509>, Error> {
        Format::certificate_list(&self.certificates)
    }

    /// The private key, parsed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the key will not parse.
    #[cfg(feature = "tls")]
    pub fn private_key(&self) -> Result<PKey<Private>, Error> {
        Format::private_key(&self.key)
    }

    /// Gives a context the chain and key to serve.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the identity carries no certificate, when a
    /// certificate or the key will not parse, or when BoringSSL rejects them.
    #[cfg(feature = "tls")]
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

/// An [`Identity`] served to the clients that ask for one server name.
///
/// `name` is a DNS name, matched without regard to case against the server
/// name a client sends (SNI, RFC 6066 §3): either exactly, or, as
/// `*.example.com`, any name of one more label (`www.example.com`, but not
/// `example.com` nor `a.b.example.com`), the way a wildcard certificate is
/// matched (RFC 6125 §6.4.3). Internationalized names are given in their
/// ASCII form (`xn--…`), which is what a client sends.
#[derive(Debug, Clone)]
pub struct NamedIdentity {
    /// The server name, or a `*.` wildcard of one.
    pub name: String,
    /// What is served for it.
    pub identity: Identity,
}

impl NamedIdentity {
    /// An identity served for `name`.
    pub fn new(name: impl Into<String>, identity: Identity) -> Self {
        Self { name: name.into(), identity }
    }

    /// `name` as it is matched: lowercased, without a trailing dot, and
    /// without the `*.` of a wildcard, and whether it was one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a name that is not a DNS name of
    /// letters, digits, hyphens and dots, with a wildcard only as the whole
    /// of its first label.
    pub fn pattern(name: &str) -> Result<(String, bool), Error> {
        let lowered = name.trim_end_matches('.').to_ascii_lowercase();
        let (wildcard, rest) = match lowered.strip_prefix("*.") {
            Some(rest) => (true, rest.to_string()),
            None => (false, lowered),
        };

        let valid = !rest.is_empty()
            && rest.len() <= 253
            && rest.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && label.bytes().all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_')
            });

        if !valid {
            return Err(Error::Invalid(format!("`{name}` is not a server name or a `*.` wildcard of one")));
        }

        Ok((rest, wildcard))
    }
}

/// The identities a server presents, chosen per handshake by the server
/// name the client asked for, and replaceable while the server runs.
///
/// A handshake is served the identity whose name matches the client's
/// server name exactly, else one whose wildcard matches it, else the
/// default; with no default, a client asking for another name is refused with
/// an `unrecognized_name` alert (RFC 6066 §3), and one asking for no name with
/// `missing_extension` (RFC 8446 §9.2). [`IdentityStore::replace`]
/// swaps the whole set at once: handshakes that start afterwards see the new
/// set, and connections already established keep the identity they were
/// given, since each holds its own reference to it.
///
/// Every identity is parsed, checked against its key and against the
/// [`TLSConfig`] it will be served under when it is put in, so a set that
/// would fail handshakes is refused before it replaces one that works.
///
/// Sessions are kept apart per certificate: a ticket issued under one
/// identity is not resumed under another (BoringSSL's per-credential
/// session ID context), so a client is never resumed into a name it was
/// not authenticated for.
pub struct IdentityStore {
    #[cfg(feature = "tls")]
    current: std::sync::RwLock<Option<std::sync::Arc<IdentitySet>>>,
}

impl std::fmt::Debug for IdentityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityStore").field("loaded", &self.loaded()).finish()
    }
}

impl IdentityStore {
    /// An empty store, which serves nothing until something is put in it.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            #[cfg(feature = "tls")]
            current: std::sync::RwLock::new(None),
        })
    }

    /// Whether anything has been put in the store.
    pub fn loaded(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }

    /// Replaces every identity at once: `default` for a client whose server
    /// name matches nothing in `names`, and each of `names` for its own.
    ///
    /// `tls` and `client_auth` are what the identities will be served under:
    /// each key is checked against `tls`'s signature algorithms, and each
    /// session is tied to `client_auth`'s rules as well as its certificate.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when there is no identity at all, for a
    /// name [`NamedIdentity::pattern`] refuses or one listed twice, and
    /// [`Error::TLS`] for a chain or key that will not parse, a key that
    /// does not belong to its certificate or that `tls` cannot sign with, and
    /// an OCSP response that is not a DER structure. Nothing is replaced on
    /// failure. Without the `tls` feature, [`Error::Invalid`].
    pub fn replace(&self, default: Option<&Identity>, names: &[NamedIdentity], tls: &TLSConfig, client_auth: Option<&ClientAuth>) -> Result<(), Error> {
        #[cfg(feature = "tls")]
        {
            let set = IdentitySet::build(default, names, tls, client_auth)?;
            *self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(set));
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (default, names, tls, client_auth);
            Err(Error::without("tls", "an identity"))
        }
    }

    /// [`IdentityStore::replace`], unless the store already holds something.
    ///
    /// # Errors
    ///
    /// As [`IdentityStore::replace`].
    pub fn load(&self, default: Option<&Identity>, names: &[NamedIdentity], tls: &TLSConfig, client_auth: Option<&ClientAuth>) -> Result<(), Error> {
        #[cfg(feature = "tls")]
        {
            let mut current = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            if current.is_none() {
                *current = Some(std::sync::Arc::new(IdentitySet::build(default, names, tls, client_auth)?));
            }
            Ok(())
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (default, names, tls, client_auth);
            Err(Error::without("tls", "an identity"))
        }
    }

    /// Makes a context choose its certificate from this store on every
    /// handshake.
    ///
    /// The choice is made in BoringSSL's early callback, after the server
    /// name has been read (from the inner ClientHello, when ECH was
    /// accepted) and before resumption is decided.
    ///
    /// That callback can refuse a client, but only with `handshake_failure`.
    /// A client no identity is for is therefore let past it, and refused with
    /// the alert that says why by the server name callback, which BoringSSL
    /// calls next, still before it needs a certificate.
    #[cfg(feature = "tls")]
    pub fn install(self: &std::sync::Arc<Self>, builder: &mut SslContextBuilder) {
        let store = std::sync::Arc::clone(self);

        builder.set_select_certificate_callback(move |mut hello| {
            let set = store.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            let Some(set) = set else {
                return Err(boring::ssl::SelectCertError::ERROR);
            };

            let name = hello.servername(boring::ssl::NameType::HOST_NAME).map(str::to_owned);
            let Some(credential) = set.select(name.as_deref()) else {
                return Ok(());
            };

            // SAFETY: the SSL is the live one the callback was handed, and
            // the credential is a complete one this store built and keeps
            // alive; `SSL_add1_credential` takes a reference of its own.
            if unsafe { boring_sys::SSL_add1_credential(hello.ssl_mut().as_ptr(), credential.0) } != 1 {
                return Err(boring::ssl::SelectCertError::ERROR);
            }

            Ok(())
        });

        let store = std::sync::Arc::clone(self);

        // Looks the name up once more rather than be told the outcome. A
        // reload in between can only leave the handshake without a
        // certificate, which fails it.
        builder.set_servername_callback(move |ssl, alert| {
            let set = store.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            let name = ssl.servername(boring::ssl::NameType::HOST_NAME);
            if set.is_some_and(|set| set.select(name).is_some()) {
                // The name is not acknowledged, as without this callback.
                return Err(boring::ssl::SniError::NOACK);
            }

            *alert = match name {
                Some(_) => boring::ssl::SslAlert::UNRECOGNIZED_NAME,
                None => boring::ssl::SslAlert::MISSING_EXTENSION,
            };
            Err(boring::ssl::SniError::ALERT_FATAL)
        });
    }
}

/// One complete set of identities, as [`IdentityStore`] swaps them.
#[cfg(feature = "tls")]
pub struct IdentitySet {
    credentials: Vec<Credential>,
    default: Option<usize>,
    exact: std::collections::HashMap<Box<[u8]>, usize>,
    wildcard: std::collections::HashMap<Box<[u8]>, usize>,
}

#[cfg(feature = "tls")]
impl IdentitySet {
    /// Parses and checks every identity; see [`IdentityStore::replace`].
    ///
    /// # Errors
    ///
    /// As [`IdentityStore::replace`].
    pub fn build(default: Option<&Identity>, names: &[NamedIdentity], tls: &TLSConfig, client_auth: Option<&ClientAuth>) -> Result<Self, Error> {
        if default.is_none() && names.is_empty() {
            return Err(Error::Invalid("a TLS server needs at least one identity".into()));
        }

        let mut set = Self {
            credentials: Vec::with_capacity(names.len() + 1),
            default: None,
            exact: std::collections::HashMap::new(),
            wildcard: std::collections::HashMap::new(),
        };

        if let Some(identity) = default {
            set.credentials.push(Credential::build(identity, tls, client_auth)?);
            set.default = Some(0);
        }

        for named in names {
            let (pattern, wildcard) = NamedIdentity::pattern(&named.name)?;
            let index = set.credentials.len();
            let table = if wildcard { &mut set.wildcard } else { &mut set.exact };
            if table.insert(pattern.into_bytes().into_boxed_slice(), index).is_some() {
                return Err(Error::Invalid(format!("`{}` is listed twice", named.name)));
            }
            set.credentials.push(Credential::build(&named.identity, tls, client_auth)?);
        }

        Ok(set)
    }

    /// The credential for a client that asked for `name`.
    pub fn select(&self, name: Option<&str>) -> Option<&Credential> {
        let index = name.and_then(|name| self.lookup(name)).or(self.default)?;
        self.credentials.get(index)
    }

    fn lookup(&self, name: &str) -> Option<usize> {
        // A server name is at most 255 octets (RFC 6066 §3 bounds it by its
        // length prefix); lowered on the stack so a handshake allocates
        // nothing to look it up.
        let name = name.trim_end_matches('.').as_bytes();
        let mut lowered = [0u8; 256];
        let lowered = lowered.get_mut(..name.len())?;
        for (to, from) in lowered.iter_mut().zip(name) {
            *to = from.to_ascii_lowercase();
        }

        if let Some(index) = self.exact.get(&*lowered) {
            return Some(*index);
        }

        let dot = lowered.iter().position(|octet| *octet == b'.')?;
        if dot == 0 {
            return None;
        }
        self.wildcard.get(&lowered[dot + 1..]).copied()
    }
}

/// A certificate chain, its key and its stapled OCSP response, ready to be
/// added to a handshake: BoringSSL's `SSL_CREDENTIAL`.
///
/// Built once when an identity is put in an [`IdentityStore`] and shared by
/// reference count with every handshake it serves, so serving it parses and
/// copies nothing.
#[cfg(feature = "tls")]
pub struct Credential(*mut boring_sys::SSL_CREDENTIAL);

// SAFETY: a credential is never changed after it is built (BoringSSL forbids
// changing one once it has been added anywhere), and BoringSSL reference
// counts it with atomics, so it may be shared and released from any thread.
#[cfg(feature = "tls")]
unsafe impl Send for Credential {}
// SAFETY: as for `Send`: every use after building only reads it.
#[cfg(feature = "tls")]
unsafe impl Sync for Credential {}

#[cfg(feature = "tls")]
impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: `self.0` is the reference `Credential::build` took, given
        // back once here.
        unsafe { boring_sys::SSL_CREDENTIAL_free(self.0) };
    }
}

#[cfg(feature = "tls")]
impl Credential {
    /// Builds the credential for `identity`.
    ///
    /// # Errors
    ///
    /// As [`IdentityStore::replace`].
    pub fn build(identity: &Identity, tls: &TLSConfig, client_auth: Option<&ClientAuth>) -> Result<Self, Error> {
        use foreign_types::ForeignType;

        let chain = identity.chain()?;
        let leaf = chain.first().ok_or_else(|| Error::TLS("identity has no certificate".into()))?;
        let key = identity.private_key()?;
        tls.check_key(&key)?;

        let public = leaf.public_key().map_err(Error::tls)?;
        if !public.public_eq(&key) {
            return Err(Error::TLS("the private key does not belong to the certificate".into()));
        }

        if let Some(response) = &identity.ocsp {
            Self::check_ocsp(response)?;
        }

        // SAFETY: takes no arguments; a null result is checked below.
        let credential = Self(unsafe { boring_sys::SSL_CREDENTIAL_new_x509() });
        if credential.0.is_null() {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        let mut ders = Vec::with_capacity(chain.len());
        for certificate in &chain {
            ders.push(certificate.to_der().map_err(Error::tls)?);
        }

        let buffers = ders.iter().map(|der| Buffer::new(der)).collect::<Result<Vec<_>, _>>()?;
        let pointers: Vec<*mut boring_sys::CRYPTO_BUFFER> = buffers.iter().map(|buffer| buffer.0).collect();

        // SAFETY: `credential` is live and not yet shared; `pointers` holds
        // `pointers.len()` live buffers, each of which the call takes its own
        // reference to.
        if unsafe { boring_sys::SSL_CREDENTIAL_set1_cert_chain(credential.0, pointers.as_ptr(), pointers.len()) } != 1 {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        // SAFETY: `credential` is live, and `key` is a live key the call
        // takes its own reference to.
        if unsafe { boring_sys::SSL_CREDENTIAL_set1_private_key(credential.0, key.as_ptr()) } != 1 {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        if let Some(response) = &identity.ocsp {
            let buffer = Buffer::new(response)?;
            // SAFETY: `credential` and `buffer` are live; the call takes its
            // own reference to the buffer.
            if unsafe { boring_sys::SSL_CREDENTIAL_set1_ocsp_response(credential.0, buffer.0) } != 1 {
                return Err(Error::tls(boring::error::ErrorStack::get()));
            }
        }

        // Sessions are partitioned by certificate and by the client
        // authentication rules, so neither a ticket from another name nor
        // one from a context that verified less is resumed here.
        let mut context = client_auth.map_or(&b"soyokaze/no-client-auth"[..], ClientAuth::session_context).to_vec();
        context.extend_from_slice(&ders[0]);
        let digest = crate::helpers::sha256::SHA256::digest(&context);

        // SAFETY: `credential` is live, and `digest` is 32 octets, the most
        // a session ID context may be, read for the length of the call.
        if unsafe { boring_sys::SSL_CREDENTIAL_set1_session_id_context(credential.0, digest.as_ptr(), digest.len()) } != 1 {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        // The context's signature algorithm list does not reach a
        // credential (see `TLSConfig::signing_algorithms`).
        let algorithms = tls.signing_algorithms()?;
        // SAFETY: `credential` is live, and `algorithms` holds
        // `algorithms.len()` code points, read for the length of the call.
        if unsafe { boring_sys::SSL_CREDENTIAL_set1_signing_algorithm_prefs(credential.0, algorithms.as_ptr(), algorithms.len()) } != 1 {
            return Err(Error::tls(boring::error::ErrorStack::get()));
        }

        // SAFETY: `credential` is live.
        if unsafe { boring_sys::SSL_CREDENTIAL_is_complete(credential.0) } != 1 {
            return Err(Error::TLS("the identity is incomplete".into()));
        }

        Ok(credential)
    }

    /// Whether `response` is at least one DER structure, a SEQUENCE whose
    /// length covers the octets exactly, as an `OCSPResponse` (RFC 6960
    /// §4.2.1) is. Its contents are the responder's, and are not read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] otherwise.
    pub fn check_ocsp(response: &[u8]) -> Result<(), Error> {
        let invalid = || Error::TLS("the OCSP response is not a DER SEQUENCE".into());
        let (&tag, rest) = response.split_first().ok_or_else(invalid)?;
        let (&first, rest) = rest.split_first().ok_or_else(invalid)?;

        if tag != 0x30 {
            return Err(invalid());
        }

        let (length, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81..=0x84 => {
                let count = usize::from(first & 0x7f);
                let octets = rest.get(..count).ok_or_else(invalid)?;
                // DER: the shortest form, so no leading zero and no long
                // form for a length under 128.
                if octets[0] == 0 || (count == 1 && octets[0] < 0x80) {
                    return Err(invalid());
                }
                (octets.iter().fold(0usize, |length, octet| (length << 8) | usize::from(*octet)), &rest[count..])
            }
            _ => return Err(invalid()),
        };

        match length == rest.len() {
            true => Ok(()),
            false => Err(invalid()),
        }
    }
}

/// A BoringSSL `CRYPTO_BUFFER` holding a copy of some octets, released when
/// dropped.
#[cfg(feature = "tls")]
struct Buffer(*mut boring_sys::CRYPTO_BUFFER);

#[cfg(feature = "tls")]
impl Buffer {
    fn new(data: &[u8]) -> Result<Self, Error> {
        // SAFETY: `data` is readable for its length; the buffer copies it,
        // and no pool is used.
        let buffer = unsafe { boring_sys::CRYPTO_BUFFER_new(data.as_ptr(), data.len(), std::ptr::null_mut()) };
        match buffer.is_null() {
            true => Err(Error::tls(boring::error::ErrorStack::get())),
            false => Ok(Self(buffer)),
        }
    }
}

#[cfg(feature = "tls")]
impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: `self.0` is the reference `Buffer::new` took.
        unsafe { boring_sys::CRYPTO_BUFFER_free(self.0) };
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
    /// disagrees with its contents, a config runs past the end, octets too
    /// few to be a config are left after the last one (RFC 9849 §4: the list
    /// is `ECHConfig ECHConfigList<4..2^16-1>`, configs and nothing else), or
    /// nothing in it is of a supported version.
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

            let contents = body.get(offset..offset + size).ok_or_else(|| Error::TLS("an ECHConfig runs past the list".into()))?;

            if version == ECHConfig::VERSION {
                configs.push(Self::contents(contents)?);
            }

            offset += size;
        }

        if offset != body.len() {
            return Err(Error::TLS("ECHConfigList ends partway into an ECHConfig".into()));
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

        let name = raw.get(offset..offset + name_length).ok_or_else(|| Error::TLS("ECHConfig public name runs past the config".into()))?;

        Ok(ECHConfig { version: ECHConfig::VERSION, public_name: String::from_utf8_lossy(name).into_owned(), maximum_name_length })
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
    #[cfg(feature = "tls")]
    pub fn generate(public_name: &str, config_id: u8) -> Result<Self, Error> {
        let pair = PKey::generate(boring::pkey::Id::X25519).map_err(Error::tls)?;
        let mut public = [0u8; 32];
        let mut private = [0u8; 32];
        let keys = match (pair.raw_public_key(&mut public), pair.raw_private_key(&mut private)) {
            (Ok(public), Ok(private)) => Self::encode(public_name, config_id, public).map(|config| Self { config, private_key: private.to_vec() }),
            (Err(error), _) | (_, Err(error)) => Err(Error::tls(error)),
        };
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
    #[cfg(feature = "tls")]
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
    #[cfg(feature = "tls")]
    pub fn of(ssl: &boring::ssl::SslRef) -> Self {
        Self { accepted: ssl.ech_accepted() }
    }

    /// Whether the server name was in fact encrypted.
    pub fn succeeded(&self) -> bool {
        self.accepted
    }
}
