//! TLS identities, context details and Encrypted Client Hello, from C.
//!
//! [`Identity`] is what a server serves, [`TLSConfig`] is how either side's
//! context is tuned, [`ECHKeys`] is what a server offers ECH with, and
//! [`ECHConfigList`] is what a client reads back out of what a server
//! published — the same parts [`crate::tls`] arranges.

use std::mem::MaybeUninit;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Slice};
use crate::tls::{ECHConfigList, ECHKeys, Identity};

/// The TLS details a context is built with, beyond its identity and roots.
///
/// The C half of [`TLSConfig`], field for field. Each string is an OpenSSL
/// list, entries separated by `:` and most preferred first; an absent slice
/// takes the safe list [`TLSConfig::default`] stands for, never BoringSSL's
/// own, wider default.
///
/// [`TLSConfig`]: crate::tls::TLSConfig
/// [`TLSConfig::default`]: crate::tls::TLSConfig::default
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TLSConfig {
    /// The cipher suites to allow, for TLS 1.2 and 1.3 in one list; entries
    /// with an RFC 8446 name restrict and order TLS 1.3, the rest TLS 1.2.
    pub ciphers: Slice,
    /// The key exchange groups to offer, most preferred first.
    pub groups: Slice,
    /// The signature algorithms to accept and sign with, as
    /// `ecdsa_secp384r1_sha384` or `rsa_pss_rsae_sha256` names.
    pub signature_algorithms: Slice,
    /// Whether the server's suite order wins over the client's. True in
    /// [`soyokaze_tls_config_default`]; a zero-initialised struct has it off,
    /// which is one more reason to start from that call.
    pub prefer_server_ciphers: bool,
    /// Whether sessions may resume over tickets.
    pub session_tickets: bool,
    /// Whether early data is allowed on a resumed session.
    pub early_data: bool,
    /// Whether certificates are compressed with zlib, as RFC 8879 describes.
    pub certificate_compression: bool,
    /// The oldest TLS version to negotiate, as its wire code: `0x0303` for
    /// TLS 1.2, `0x0304` for TLS 1.3. Zero takes the default, TLS 1.2, so a
    /// zero-initialised struct keeps working; anything older than TLS 1.2,
    /// or unknown, makes building a context fail.
    pub minimum_version: u16,
}

impl TLSConfig {
    /// The [`TLSConfig`] this stands for.
    ///
    /// `None` when a string is not UTF-8.
    ///
    /// [`TLSConfig`]: crate::tls::TLSConfig
    ///
    /// # Safety
    ///
    /// Each slice must either be absent or point to its stated number of
    /// readable octets.
    pub unsafe fn parse(&self) -> Option<crate::tls::TLSConfig> {
        let text = |slice: Slice| match slice.data.is_null() {
            true => Some(None),
            // SAFETY: the caller promises `slice.data` is null or points to
            // `slice.len` readable octets, which outlive this call.
            false => unsafe { Slice::borrow_text(slice.data, slice.len) }.map(|text| Some(text.to_owned())),
        };

        Some(crate::tls::TLSConfig {
            ciphers: text(self.ciphers)?,
            groups: text(self.groups)?,
            signature_algorithms: text(self.signature_algorithms)?,
            prefer_server_ciphers: self.prefer_server_ciphers,
            session_tickets: self.session_tickets,
            early_data: self.early_data,
            certificate_compression: self.certificate_compression,
            minimum_version: match self.minimum_version {
                0 => crate::tls::TLSConfig::MINIMUM_VERSION,
                code => crate::tls::TLSVersion(code),
            },
        })
    }
}

/// The default [`TLSConfig`], to be adjusted and passed back.
///
/// [`TLSConfig`]: crate::tls::TLSConfig
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_tls_config_default() -> TLSConfig {
    crate::ffi::Guard::run(move || {
        let config = crate::tls::TLSConfig::default();

        TLSConfig {
            ciphers: Slice::ABSENT,
            groups: Slice::ABSENT,
            signature_algorithms: Slice::ABSENT,
            prefer_server_ciphers: config.prefer_server_ciphers,
            session_tickets: config.session_tickets,
            early_data: config.early_data,
            certificate_compression: config.certificate_compression,
            minimum_version: config.minimum_version.0,
        }
    })
}

/// An identity from a certificate chain and a private key.
///
/// Each chain entry and the key are DER or PEM, so the chain may arrive as one
/// PEM bundle, as one certificate per entry, or as a mixture of the two.
/// Nothing is parsed here; a malformed chain or key surfaces when a context is
/// built from it. Returns null when `key` or any certificate is null; a null
/// `certificates` carries none, whatever `certificate_count` says.
///
/// # Safety
///
/// `certificates` must point to `certificate_count` readable slices whose own
/// pointers are valid, and `key` must point to `key_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_identity_new(certificates: *const Slice, certificate_count: usize, key: *const u8, key_len: usize) -> *mut Identity {
    crate::ffi::Guard::run(move || {
        // SAFETY: `key` points to `key_len` readable octets, as the caller
        // promises.
        let Some(key) = (unsafe { Slice::borrow(key, key_len) }) else {
            return std::ptr::null_mut();
        };

        // SAFETY: `certificates` is null or points to `certificate_count`
        // slices, as the caller promises.
        let certificates = unsafe { Slice::array(certificates, certificate_count) };

        // SAFETY: each slice points to its stated number of readable octets, as
        // the caller promises.
        let Some(chain) = certificates.iter().map(|slice| unsafe { Slice::borrow(slice.data, slice.len) }.map(<[u8]>::to_vec)).collect::<Option<Vec<_>>>() else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(Identity::new(chain, key.to_vec())))
    })
}

/// An identity from a PKCS#12 archive, as `.p12` and `.pfx` files carry.
///
/// Pass an empty `passphrase` for an archive protected by none. Everything is
/// parsed here, and kept as DER afterwards, so the passphrase is not retained.
///
/// # Safety
///
/// `data` and `passphrase` must point to their stated number of readable
/// octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_identity_from_pkcs12(data: *const u8, data_len: usize, passphrase: *const u8, passphrase_len: usize, out: Option<&mut MaybeUninit<*mut Identity>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets; `passphrase` is null or points to `passphrase_len`
        // readable octets; all of which outlive this call.
        let (Some(data), Some(passphrase)) = (unsafe { Slice::borrow(data, data_len) }, unsafe { Slice::borrow_text(passphrase, passphrase_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = Identity::from_pkcs12(data, passphrase);
        ErrorHandle::complete(out, error, result.map(|identity| Box::into_raw(Box::new(identity))))
    })
}

/// Releases an [`Identity`].
///
/// A configuration that borrowed the identity has already copied what it
/// needs, so freeing it does not unsettle a running server.
///
/// # Safety
///
/// `identity` must come from `soyokaze_identity_new` or
/// `soyokaze_identity_from_pkcs12` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_identity_free(identity: *mut Identity) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `identity` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(identity) }
    })
}

/// Generates a fresh X25519 key pair and the config that publishes it.
///
/// `public_name` is what a watcher sees instead of the real server name, and
/// must be a name the server can present a certificate for. `config_id` lets
/// a server tell its own configs apart while rotating them.
///
/// # Safety
///
/// `public_name` must point to `public_name_len` readable octets, and `out`
/// must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_keys_generate(public_name: *const u8, public_name_len: usize, config_id: u8, out: Option<&mut MaybeUninit<*mut ECHKeys>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `public_name` is null or points to
        // `public_name_len` readable octets, which outlive this call.
        let Some(public_name) = (unsafe { Slice::borrow_text(public_name, public_name_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        if public_name.len() > 255 {
            return ErrorHandle::refuse(error, Status::Invalid);
        }

        let result = ECHKeys::generate(public_name, config_id);
        ErrorHandle::complete(out, error, result.map(|keys| Box::into_raw(Box::new(keys))))
    })
}

/// Rebuilds ECH keys from a stored config and private key.
///
/// This is how a server keeps offering the same config across restarts:
/// persist `soyokaze_ech_keys_config` and `soyokaze_ech_keys_private_key`, and
/// hand them back here. Returns null when an argument is null, or when
/// `config` is longer than an `ECHConfigList` can carry, so
/// [`soyokaze_ech_keys_config_list`] can always publish what this returns.
///
/// # Safety
///
/// `config` and `private_key` must point to their stated number of readable
/// octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_keys_new(config: *const u8, config_len: usize, private_key: *const u8, private_key_len: usize) -> *mut ECHKeys {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `config` is null or points to `config_len`
        // readable octets; `private_key` is null or points to `private_key_len`
        // readable octets; all of which outlive this call.
        let (Some(config), Some(private_key)) = (unsafe { Slice::borrow(config, config_len) }, unsafe { Slice::borrow(private_key, private_key_len) }) else {
            return std::ptr::null_mut();
        };

        if u16::try_from(config.len()).is_err() {
            return std::ptr::null_mut();
        }

        Box::into_raw(Box::new(ECHKeys { config: config.to_vec(), private_key: private_key.to_vec() }))
    })
}

/// Releases an [`ECHKeys`].
///
/// # Safety
///
/// `keys` must come from `soyokaze_ech_keys_generate` or
/// `soyokaze_ech_keys_new` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_keys_free(keys: *mut ECHKeys) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `keys` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(keys) }
    })
}

/// The raw ECHConfig, borrowed from `keys`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_keys_config(keys: Option<&ECHKeys>) -> Slice {
    crate::ffi::Guard::run(move || {
        match keys {
            Some(keys) => Slice::new(&keys.config),
            None => Slice::ABSENT,
        }
    })
}

/// The raw X25519 private key, borrowed from `keys`.
///
/// Handle with care: this is the secret half.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_keys_private_key(keys: Option<&ECHKeys>) -> Slice {
    crate::ffi::Guard::run(move || {
        match keys {
            Some(keys) => Slice::new(&keys.private_key),
            None => Slice::ABSENT,
        }
    })
}

/// The config wrapped as a one-entry `ECHConfigList`, owned by the caller.
///
/// This is what goes in a client configuration's ECH entry, and what a server
/// publishes in DNS. Empty when `keys` is null.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_keys_config_list(keys: Option<&ECHKeys>) -> Buffer {
    crate::ffi::Guard::run(move || {
        match keys {
            // `soyokaze_ech_keys_new` refuses a config the list cannot carry, so
            // the list always builds; an empty buffer stands for the impossible.
            Some(keys) => keys.config_list().map_or(Buffer::EMPTY, Buffer::new),
            None => Buffer::EMPTY,
        }
    })
}

/// Parses a published `ECHConfigList`.
///
/// Configurations of other versions are skipped rather than rejected.
///
/// # Safety
///
/// `data` must point to `data_len` readable octets, and `out` must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_config_list_parse(data: *const u8, data_len: usize, out: Option<&mut MaybeUninit<*mut ECHConfigList>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets, which outlive this call.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let result = ECHConfigList::parse(data);
        ErrorHandle::complete(out, error, result.map(|list| Box::into_raw(Box::new(list))))
    })
}

/// Releases an [`ECHConfigList`].
///
/// # Safety
///
/// `list` must come from `soyokaze_ech_config_list_parse` and not have been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_config_list_free(list: *mut ECHConfigList) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `list` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(list) }
    })
}

/// How many configurations the list holds.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_config_list_count(list: Option<&ECHConfigList>) -> usize {
    crate::ffi::Guard::run(move || {
        list.map_or(0, |list| list.configs.len())
    })
}

/// The config version at `index`, or zero when there is no such config.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_config_version(list: Option<&ECHConfigList>, index: usize) -> u16 {
    crate::ffi::Guard::run(move || {
        list.and_then(|list| list.configs.get(index)).map_or(0, |config| config.version)
    })
}

/// The public name at `index`, borrowed from `list`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_config_public_name(list: Option<&ECHConfigList>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(list.and_then(|list| list.configs.get(index)).map(|config| config.public_name.as_str()))
    })
}

/// The padded name length at `index`, or `-1` when there is no such config.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_config_maximum_name_length(list: Option<&ECHConfigList>, index: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        list
            .and_then(|list| list.configs.get(index))
            .map_or(-1, |config| config.maximum_name_length as i32)
    })
}

/// One host's ECH configuration list.
///
/// A host of `*` applies wherever no exact entry matches, as
/// [`ClientConfig::ech`] documents.
///
/// [`ClientConfig::ech`]: crate::api::client::ClientConfig::ech
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ECHEntry {
    /// The host the list applies to.
    pub host: Slice,
    /// The `ECHConfigList`, as `soyokaze_ech_keys_config_list` produces it.
    pub config_list: Slice,
}

/// The one TLS version this library speaks, as its wire code.
///
/// Nothing below TLS 1.3 is offered or accepted.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_tls_version_1_3() -> u16 {
    crate::ffi::Guard::run(move || {
        crate::tls::TLSVersion::V1_3.0
    })
}

/// Which encoding a certificate or key blob is in.
///
/// The C half of [`Format`]. One DER blob holds exactly one object, while one
/// PEM blob holds as many as were concatenated into it — which is how a chain,
/// or a chain and its key, is usually shipped in a single file.
///
/// [`Format`]: crate::tls::Format
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    /// Binary DER.
    DER = 0,
    /// Base64 DER between armour lines.
    PEM = 1,
}

impl Format {
    /// The C half of `format`.
    pub fn build(format: crate::tls::Format) -> Self {
        match format {
            crate::tls::Format::DER => Self::DER,
            crate::tls::Format::PEM => Self::PEM,
        }
    }
}

/// The ASN.1 tag every DER object read here opens with: a SEQUENCE.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_format_sequence() -> u8 {
    crate::ffi::Guard::run(move || {
        crate::tls::Format::SEQUENCE
    })
}

/// The format a blob is in, recognised from its contents.
///
/// The first octet that is not whitespace decides it: DER starts with
/// [`soyokaze_format_sequence`], and anything else is read as PEM.
///
/// # Safety
///
/// `raw` must either be null or point to `raw_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_format_of(raw: *const u8, raw_len: usize) -> Format {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `raw` is null or points to `raw_len` readable
        // octets, which outlive this call.
        Format::build(crate::tls::Format::of(unsafe { Slice::borrow(raw, raw_len) }.unwrap_or_default()))
    })
}

/// How many certificates a blob holds, or `-1` when it will not parse.
///
/// A DER blob carries exactly one; a PEM blob carries as many as it holds.
/// Sections that are not certificates are skipped, so a file holding a chain
/// and its key counts the chain alone.
///
/// # Safety
///
/// As [`soyokaze_format_of`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_format_certificate_count(raw: *const u8, raw_len: usize) -> isize {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `raw` is null or points to `raw_len` readable
        // octets, which outlive this call.
        let raw = unsafe { Slice::borrow(raw, raw_len) }.unwrap_or_default();

        match crate::tls::Format::certificates(raw) {
            Ok(certificates) => certificates.len() as isize,
            Err(_) => -1,
        }
    })
}

/// The certificate at `index` within a blob, as DER, owned by the caller.
///
/// An empty buffer with a null pointer means the blob will not parse or holds
/// no certificate there.
///
/// # Safety
///
/// As [`soyokaze_format_of`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_format_certificate(raw: *const u8, raw_len: usize, index: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `raw` is null or points to `raw_len` readable
        // octets, which outlive this call.
        let raw = unsafe { Slice::borrow(raw, raw_len) }.unwrap_or_default();

        let Ok(certificates) = crate::tls::Format::certificates(raw) else {
            return Buffer::EMPTY;
        };

        match certificates.get(index).and_then(|certificate| certificate.to_der().ok()) {
            Some(der) => Buffer::new(der),
            None => Buffer::EMPTY,
        }
    })
}

/// The private key in a blob, as DER, owned by the caller.
///
/// An empty buffer with a null pointer means the blob carries no key that will
/// parse.
///
/// # Safety
///
/// As [`soyokaze_format_of`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_format_private_key(raw: *const u8, raw_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `raw` is null or points to `raw_len` readable
        // octets, which outlive this call.
        let raw = unsafe { Slice::borrow(raw, raw_len) }.unwrap_or_default();

        match crate::tls::Format::private_key(raw).and_then(|key| key.private_key_to_der().map_err(crate::errors::Error::tls)) {
            Ok(der) => Buffer::new(der),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// What a connection turned out to be underneath.
///
/// The C half of [`Security`], with the codes it carries flattened: a `-1`
/// stands for a value the handshake did not settle. Stamped on every message a
/// connection receives, which is what `soyokaze_message_tls` and its
/// neighbours read out.
///
/// [`Security`]: crate::tls::Security
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Security {
    /// Whether the transport underneath authenticated the peer.
    pub secure: bool,
    /// Whether the message arrived in early data, and so may be a replay.
    pub early_data: bool,
    /// Whether the transport underneath was TLS.
    pub tls: bool,
    /// The negotiated TLS version's wire code, or `-1`.
    pub tls_version: i32,
    /// The negotiated named group's wire code, or `-1`.
    pub tls_group: i32,
    /// The negotiated cipher suite's wire code, or `-1`.
    pub tls_cipher: i32,
    /// Whether the transport underneath was QUIC.
    pub quic: bool,
    /// The negotiated QUIC version, or `-1`.
    pub quic_version: i64,
}

impl Security {
    /// The C half of `security`.
    pub fn build(security: &crate::tls::Security) -> Self {
        Self {
            secure: security.secure,
            early_data: security.early_data,
            tls: security.tls,
            tls_version: security.tls_version.map_or(-1, |version| version.0 as i32),
            tls_group: security.tls_group.map_or(-1, |group| group.0 as i32),
            tls_cipher: security.tls_cipher.map_or(-1, |cipher| cipher.0 as i32),
            quic: security.quic,
            quic_version: security.quic_version.map_or(-1, |version| version as i64),
        }
    }

    /// The [`Security`] this stands for.
    ///
    /// [`Security`]: crate::tls::Security
    pub fn parse(&self) -> crate::tls::Security {
        crate::tls::Security {
            secure: self.secure,
            early_data: self.early_data,
            tls: self.tls,
            tls_version: u16::try_from(self.tls_version).ok().map(crate::tls::TLSVersion),
            tls_group: u16::try_from(self.tls_group).ok().map(crate::tls::TLSGroup),
            tls_cipher: u16::try_from(self.tls_cipher).ok().map(crate::tls::TLSCipher),
            quic: self.quic,
            quic_version: u32::try_from(self.quic_version).ok(),
            peer_certificate: None,
        }
    }
}

/// What a plain connection reports: nothing negotiated at all.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_security_default() -> Security {
    crate::ffi::Guard::run(move || {
        Security::build(&crate::tls::Security::default())
    })
}

/// What a QUIC connection reports.
///
/// QUIC always carries TLS 1.3, but the QUIC stack does not hand its session
/// out, so the cipher suite and group are left unsettled. A negative
/// `quic_version` stands for a handshake that has not settled one yet.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_security_quic(quic_version: i64) -> Security {
    crate::ffi::Guard::run(move || {
        Security::build(&crate::tls::Security::quic(u32::try_from(quic_version).ok()))
    })
}

/// Stamps what the transport turned out to be onto a message.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_security_apply(security: Option<&Security>, message: Option<&mut crate::types::Message>) -> bool {
    crate::ffi::Guard::run(move || {
        let (Some(security), Some(message)) = (security, message) else {
            return false;
        };

        security.parse().apply(message);
        true
    })
}

/// What a message's connection turned out to be underneath.
///
/// The same values `soyokaze_message_tls` and its neighbours read out, in one
/// call.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_message_security(message: Option<&crate::types::Message>) -> Security {
    crate::ffi::Guard::run(move || {
        match message {
            Some(message) => Security::build(&message.security),
            None => Security::build(&crate::tls::Security::default()),
        }
    })
}

/// The version an ECH configuration must carry to be understood.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_config_supported_version() -> u16 {
    crate::ffi::Guard::run(move || {
        crate::tls::ECHConfig::VERSION
    })
}

/// The one key encapsulation mechanism this library generates keys for.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_kem_x25519_hkdf_sha256() -> u16 {
    crate::ffi::Guard::run(move || {
        ECHKeys::KEM_X25519_HKDF_SHA256
    })
}

/// The one key derivation function this library offers.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_kdf_hkdf_sha256() -> u16 {
    crate::ffi::Guard::run(move || {
        ECHKeys::KDF_HKDF_SHA256
    })
}

/// The one AEAD this library offers.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_aead_aes_128_gcm() -> u16 {
    crate::ffi::Guard::run(move || {
        ECHKeys::AEAD_AES_128_GCM
    })
}

/// How long a name a generated configuration says it can cover.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_ech_maximum_name_length() -> u8 {
    crate::ffi::Guard::run(move || {
        ECHKeys::MAXIMUM_NAME_LENGTH
    })
}

/// The configuration list an ECH key pair advertises, encoded, owned by the
/// caller.
///
/// A server publishes this in DNS; a client hands it back through
/// `soyokaze_client_config_t`.
///
/// An empty buffer comes back when the name or the key is longer than its
/// length prefix can describe, or the name is not UTF-8.
///
/// # Safety
///
/// `public_key` must either be null or point to `public_key_len` readable
/// octets, and `public_name` to `public_name_len` of them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_ech_keys_encode(public_name: *const u8, public_name_len: usize, config_id: u8, public_key: *const u8, public_key_len: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `public_name` is null or points to
        // `public_name_len` readable octets, which outlive this call.
        let Some(public_name) = (unsafe { Slice::borrow_text(public_name, public_name_len) }) else {
            return Buffer::EMPTY;
        };

        // SAFETY: the caller promises `public_key` is null or points to
        // `public_key_len` readable octets, which outlive this call.
        let public_key = unsafe { Slice::borrow(public_key, public_key_len) }.unwrap_or_default();

        match ECHKeys::encode(public_name, config_id, public_key) {
            Ok(config) => Buffer::new(config),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// How many certificates the identity's chain holds, or `-1` when it will not
/// parse.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_identity_certificate_count(identity: Option<&Identity>) -> isize {
    crate::ffi::Guard::run(move || {
        let Some(identity) = identity else {
            return -1;
        };

        match identity.chain() {
            Ok(chain) => chain.len() as isize,
            Err(_) => -1,
        }
    })
}

/// The certificate at `index` in the identity's chain, as DER, owned by the
/// caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_identity_certificate(identity: Option<&Identity>, index: usize) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(identity) = identity else {
            return Buffer::EMPTY;
        };

        let Ok(chain) = identity.chain() else {
            return Buffer::EMPTY;
        };

        match chain.get(index).and_then(|certificate| certificate.to_der().ok()) {
            Some(der) => Buffer::new(der),
            None => Buffer::EMPTY,
        }
    })
}

/// The identity's private key, as DER, owned by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_identity_private_key(identity: Option<&Identity>) -> Buffer {
    crate::ffi::Guard::run(move || {
        let Some(identity) = identity else {
            return Buffer::EMPTY;
        };

        match identity.private_key().and_then(|key| key.private_key_to_der().map_err(crate::errors::Error::tls)) {
            Ok(der) => Buffer::new(der),
            Err(_) => Buffer::EMPTY,
        }
    })
}

/// Staples `ocsp`, a DER `OCSPResponse` (RFC 6960 §4.2.1), to every
/// handshake that serves this identity, as [`Identity::with_ocsp`] does; an
/// absent `ocsp` staples nothing. Nothing is fetched: the caller refreshes
/// the response and hands the new one to `soyokaze_server_reload`. Whether
/// it is DER is checked when a server takes the identity.
///
/// # Safety
///
/// `ocsp` must either be null or point to `ocsp_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_identity_set_ocsp(identity: Option<&mut Identity>, ocsp: *const u8, ocsp_len: usize) -> Status {
    crate::ffi::Guard::run(move || {
        let Some(identity) = identity else {
            return Status::Invalid;
        };

        // SAFETY: the caller promises `ocsp` is null or points to `ocsp_len`
        // readable octets.
        identity.ocsp = unsafe { Slice::borrow(ocsp, ocsp_len) }.map(<[u8]>::to_vec);
        Status::Ok
    })
}
