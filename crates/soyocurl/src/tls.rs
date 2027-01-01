//! The TLS options: trust (`--cacert`, `--capath`, `-k`), client
//! certificates (`-E`, `--key`, `--cert-type`, `--key-type`, `--pass`),
//! versions (`--tlsv1.x`, `--tls-max`), algorithms (`--ciphers`,
//! `--curves`, `--sigalgs`), `--pinnedpubkey`, `--crlfile`, `--ech`, and
//! their `--proxy-` counterparts.
//!
//! Soyokaze builds its TLS contexts with BoringSSL; the options are set on
//! the [`TLSConfig`] the client starts from, and what that does not hold is
//! set on the context builder before the client first dials, through the
//! connector it keeps ([`Client::connector`]).
//!
//! [`TLSConfig`]: soyokaze::TLSConfig
//! [`Client::connector`]: soyokaze::Client::connector

use crate::failure::Failure;
use crate::operation::Operation;
use boring::ssl::{SslConnectorBuilder, SslVerifyMode, SslVersion};
use boring::x509::store::{X509StoreBuilder, X509StoreBuilderRef};
use soyokaze::{AnyConnection, Client, ClientConfig, Connection, Identity, TLSConfig, TLSVersion, Version};

/// The TLS options of one side (the origin or the proxy).
#[derive(Clone, Debug, Default)]
pub struct TLSOptions {
    /// `-k`.
    pub insecure: bool,
    /// `--cacert`.
    pub cacert: Option<String>,
    /// `--capath`.
    pub capath: Option<String>,
    /// `-E`.
    pub cert: Option<String>,
    /// `--cert-type`.
    pub cert_type: Option<String>,
    /// `--key`.
    pub key: Option<String>,
    /// `--key-type`.
    pub key_type: Option<String>,
    /// `--pass`.
    pub password: Option<String>,
    /// `--pinnedpubkey`.
    pub pinned: Option<String>,
    /// `--crlfile`.
    pub crlfile: Option<String>,
    /// `--ciphers` and `--tls13-ciphers`.
    pub ciphers: Option<String>,
    /// The lowest version, curl's numbering.
    pub minimum: u8,
    /// The highest version, curl's numbering; 0 for none.
    pub maximum: u8,
}

/// Turns the options into TLS settings.
pub struct TLSSetup;

impl TLSSetup {
    /// The origin's options.
    pub fn origin(operation: &Operation) -> TLSOptions {
        TLSOptions {
            insecure: operation.insecure,
            cacert: operation.cacert.clone(),
            capath: operation.capath.clone(),
            cert: operation.cert.clone(),
            cert_type: operation.cert_type.clone(),
            key: operation.key.clone(),
            key_type: operation.key_type.clone(),
            password: operation.key_password.clone(),
            pinned: operation.pinned_public_key.clone(),
            crlfile: operation.crlfile.clone(),
            ciphers: TLSSetup::ciphers(&operation.ciphers, &operation.tls13_ciphers),
            minimum: operation.tls_min,
            maximum: operation.tls_max,
        }
    }

    /// The proxy's options.
    pub fn proxy(operation: &Operation) -> TLSOptions {
        TLSOptions {
            insecure: operation.proxy_insecure,
            cacert: operation.proxy_cacert.clone(),
            capath: operation.proxy_capath.clone(),
            cert: operation.proxy_cert.clone(),
            cert_type: operation.proxy_cert_type.clone(),
            key: operation.proxy_key.clone(),
            key_type: operation.proxy_key_type.clone(),
            password: operation.proxy_key_password.clone(),
            pinned: operation.proxy_pinned_public_key.clone(),
            crlfile: operation.proxy_crlfile.clone(),
            ciphers: TLSSetup::ciphers(&operation.proxy_ciphers, &operation.proxy_tls13_ciphers),
            minimum: operation.proxy_tls_min,
            maximum: 0,
        }
    }

    /// The two cipher lists curl takes as the one BoringSSL does.
    fn ciphers(list: &Option<String>, tls13: &Option<String>) -> Option<String> {
        let lists: Vec<&str> = list.iter().chain(tls13).map(String::as_str).collect();
        (!lists.is_empty()).then(|| lists.join(":"))
    }

    /// The BoringSSL version for curl's numbering (1 = 1.0 … 4 = 1.3).
    pub fn version(number: u8) -> Option<SslVersion> {
        match number {
            1 => Some(SslVersion::TLS1),
            2 => Some(SslVersion::TLS1_1),
            3 => Some(SslVersion::TLS1_2),
            4 => Some(SslVersion::TLS1_3),
            _ => None,
        }
    }

    /// The roots to trust: `--cacert` and every certificate file in
    /// `--capath`, or `None` for the platform's.
    ///
    /// # Errors
    ///
    /// [`Failure::SSL_CACERT_BADFILE`] for a file that cannot be read.
    pub fn roots(options: &TLSOptions) -> Result<Option<Vec<Vec<u8>>>, Failure> {
        let mut roots: Vec<Vec<u8>> = Vec::new();
        if let Some(path) = &options.cacert {
            roots.push(
                std::fs::read(path)
                    .map_err(|error| Failure::new(Failure::SSL_CACERT_BADFILE, format!("error setting certificate file: {} ({})", path, error)))?,
            );
        }
        if let Some(directory) = &options.capath {
            for part in directory.split(':') {
                let entries = std::fs::read_dir(part)
                    .map_err(|error| Failure::new(Failure::SSL_CACERT_BADFILE, format!("error setting certificate path: {} ({})", part, error)))?;
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file()
                        && let Ok(octets) = std::fs::read(&path)
                        && soyokaze::tls::Format::certificates(&octets).is_ok()
                    {
                        roots.push(octets);
                    }
                }
            }
        }
        Ok(if roots.is_empty() { None } else { Some(roots) })
    }

    /// The client certificate and key, if `-E` was given.
    ///
    /// # Errors
    ///
    /// [`Failure::SSL_CERTPROBLEM`] for a certificate or key that cannot be
    /// read or decrypted.
    pub fn identity(options: &TLSOptions) -> Result<Option<Identity>, Failure> {
        let Some(path) = &options.cert else { return Ok(None) };
        let fail = |message: String| Failure::new(Failure::SSL_CERTPROBLEM, format!("could not load client certificate {}: {}", path, message));
        let octets = std::fs::read(path).map_err(|error| fail(error.to_string()))?;
        let kind = options.cert_type.as_deref().unwrap_or("PEM").to_ascii_uppercase();
        let password = options.password.clone().unwrap_or_default();
        if kind == "P12" {
            let archive = boring::pkcs12::Pkcs12::from_der(&octets).map_err(|error| fail(error.to_string()))?;
            let parsed = archive.parse(&password).map_err(|error| fail(error.to_string()))?;
            let (certificate, key) = (parsed.cert, parsed.pkey);
            let mut certificates = vec![certificate.to_der().map_err(|error| fail(error.to_string()))?];
            for extra in parsed.chain.into_iter().flatten() {
                certificates.push(extra.to_der().map_err(|error| fail(error.to_string()))?);
            }
            let key = key.private_key_to_der().map_err(|error| fail(error.to_string()))?;
            return Ok(Some(Identity::new(certificates, key)));
        }
        if kind != "PEM" && kind != "DER" {
            return Err(Failure::new(Failure::NOT_BUILT_IN, format!("certificate type {} is not supported", kind)));
        }
        let key_octets = match &options.key {
            Some(key) => std::fs::read(key).map_err(|error| fail(error.to_string()))?,
            None => octets.clone(),
        };
        let key = if key_octets.windows(9).any(|window| window == b"ENCRYPTED") || options.password.is_some() {
            let parsed = boring::pkey::PKey::private_key_from_pem_passphrase(&key_octets, password.as_bytes()).map_err(|error| fail(error.to_string()))?;
            parsed.private_key_to_der().map_err(|error| fail(error.to_string()))?
        } else {
            key_octets
        };
        Ok(Some(Identity::new(vec![octets], key)))
    }

    /// Fills in `config` from the origin's options, before the client is
    /// made.
    ///
    /// # Errors
    ///
    /// As [`TLSSetup::roots`] and [`TLSSetup::identity`], and
    /// [`Failure::NOT_BUILT_IN`] for what this build cannot do.
    pub fn configure(operation: &Operation, config: &mut ClientConfig) -> Result<(), Failure> {
        let options = TLSSetup::origin(operation);
        config.roots = TLSSetup::roots(&options)?;
        config.identity = TLSSetup::identity(&options)?;
        let mut tls = TLSConfig::default();
        if options.ciphers.is_some() {
            tls.ciphers = options.ciphers.clone();
        }
        if let Some(curves) = &operation.curves {
            tls.groups = Some(curves.clone());
        }
        if let Some(algorithms) = &operation.signature_algorithms {
            tls.signature_algorithms = Some(algorithms.clone());
        }
        tls.minimum_version = match operation.tls_min {
            0..=3 => TLSVersion::V1_2,
            _ => TLSVersion::V1_3,
        };
        if operation.tls_min > 0 && operation.tls_min < 3 {
            crate::report::Report::warn("TLS 1.0 and 1.1 are not offered by this build; TLS 1.2 is the lowest version");
        }
        if operation.no_session_id {
            config.max_tls_sessions = 0;
        }
        config.tls = tls;
        if let Some(ech) = &operation.ech
            && let Some(list) = ech.strip_prefix("ecl:")
        {
            let decoded = soyokaze::codecs::base64::Base64::decode(list).map_err(|_| Failure::new(Failure::FAILED_INIT, "bad --ech ecl: value"))?;
            config.ech.insert("*".to_string(), decoded);
        }
        if operation.cert_status {
            return Err(Failure::new(Failure::NOT_BUILT_IN, "--cert-status is not supported by this build"));
        }
        Ok(())
    }

    /// Builds the context the client dials the origin with, after it is
    /// made: what the [`TLSConfig`] cannot say.
    ///
    /// # Errors
    ///
    /// The context cannot be built.
    pub fn install(client: &Client, operation: &Operation, pin_mismatch: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> Result<(), Failure> {
        let options = TLSSetup::origin(operation);
        let versions: Vec<Version> = client.config.versions.iter().copied().filter(|version| *version != Version::V3_0).collect();
        let versions = if versions.is_empty() { vec![Version::V1_1] } else { versions };
        let mut builder = client
            .config
            .tls
            .client_builder(client.config.roots.as_deref().unwrap_or(&[]), &versions, client.config.identity.as_ref())
            .map_err(|error| Failure::from_error(&error, crate::failure::Stage::Connect))?;
        TLSSetup::customize(&mut builder, &options, pin_mismatch)?;
        if operation.ech.as_deref() == Some("grease") {
            crate::report::Report::note("ECH GREASE is sent by BoringSSL only when the server publishes no ECH configuration");
        }
        let _ = client.connector.set(builder.build());
        if let Some(path) = &options.crlfile {
            // QUIC contexts verify against a store of the client's own.
            let fail = |error: soyokaze::Error| Failure::from_error(&error, crate::failure::Stage::Connect);
            let roots = match &client.config.roots {
                Some(roots) => soyokaze::tls::Format::certificate_list(roots).map_err(fail)?,
                None => soyokaze::tls::PlatformRoots::shared().map_err(fail)?.certificates.clone(),
            };
            let bad = |error: boring::error::ErrorStack| Failure::new(Failure::SSL_CACERT_BADFILE, error.to_string());
            let mut store = X509StoreBuilder::new().map_err(bad)?;
            for root in roots {
                store.add_cert(root).map_err(bad)?;
            }
            TLSSetup::add_crl(&mut store, path)?;
            let _ = client.trusted.set(std::sync::Arc::new(store.build()));
        }

        let proxy = TLSSetup::proxy(operation);
        let roots = TLSSetup::roots(&proxy)?.or_else(|| client.config.roots.clone());
        let identity = TLSSetup::identity(&proxy)?;
        let mut proxy_tls = client.config.tls.clone();
        proxy_tls.ciphers = proxy.ciphers.clone().or(TLSConfig::default().ciphers);
        proxy_tls.minimum_version = TLSVersion::V1_2;
        let mut proxy_builder = proxy_tls
            .client_builder(roots.as_deref().unwrap_or(&[]), &[Version::V1_1], identity.as_ref())
            .map_err(|error| Failure::from_error(&error, crate::failure::Stage::Proxy))?;
        TLSSetup::customize(&mut proxy_builder, &proxy, pin_mismatch)?;
        let _ = client.proxy_connector.set(proxy_builder.build());
        Ok(())
    }

    /// Sets a client that does not check certificates (`--doh-insecure`).
    ///
    /// # Errors
    ///
    /// The context cannot be built.
    pub fn install_insecure(client: &Client) -> Result<(), String> {
        let mut builder = client.config.tls.client_builder(&[], &[Version::V2_0, Version::V1_1], None).map_err(|error| error.to_string())?;
        builder.set_verify(SslVerifyMode::NONE);
        let _ = client.connector.set(builder.build());
        Ok(())
    }

    /// What every context built from `options` gets beyond [`TLSConfig`].
    /// A server key that does not match `--pinnedpubkey` sets
    /// `pin_mismatch`, so the failure can be told apart from any other
    /// verification failure (curl's exit status 90 rather than 60).
    ///
    /// # Errors
    ///
    /// A version, CRL or pinned key that cannot be set.
    pub fn customize(
        builder: &mut SslConnectorBuilder,
        options: &TLSOptions,
        pin_mismatch: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), Failure> {
        if let Some(maximum) = TLSSetup::version(options.maximum) {
            builder.set_max_proto_version(Some(maximum)).map_err(|error| Failure::new(Failure::SSL_CONNECT_ERROR, error.to_string()))?;
        }
        if let Some(path) = &options.crlfile {
            TLSSetup::add_crl(builder.cert_store_mut(), path)?;
        }
        let pins = match &options.pinned {
            Some(pinned) => Some(TLSSetup::pins(pinned)?),
            None => None,
        };
        let insecure = options.insecure;
        let mismatch = std::sync::Arc::clone(pin_mismatch);
        if insecure || pins.is_some() {
            let mode = if insecure && pins.is_none() { SslVerifyMode::NONE } else { SslVerifyMode::PEER };
            builder.set_verify_callback(mode, move |preverified, context| {
                let trusted = insecure || preverified;
                let Some(pins) = &pins else { return trusted };
                if context.error_depth() != 0 {
                    return trusted;
                }
                let Some(certificate) = context.current_cert() else { return false };
                let pinned = TLSSetup::matches(certificate, pins);
                if !pinned {
                    mismatch.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                trusted && pinned
            });
        }
        Ok(())
    }

    /// Has `store` check certificates against the CRL in the file at `path`.
    ///
    /// # Errors
    ///
    /// [`Failure::SSL_CACERT_BADFILE`] for a CRL that cannot be read.
    pub fn add_crl(store: &mut X509StoreBuilderRef, path: &str) -> Result<(), Failure> {
        let fail = |error: String| Failure::new(Failure::SSL_CACERT_BADFILE, format!("error loading CRL file {}: {}", path, error));
        let octets = std::fs::read(path).map_err(|error| fail(error.to_string()))?;
        let crl = boring::x509::crl::X509Crl::from_pem(&octets)
            .or_else(|_| boring::x509::crl::X509Crl::from_der(&octets))
            .map_err(|error| fail(error.to_string()))?;
        store.add_crl(crl).map_err(|error| fail(error.to_string()))?;
        store.set_flags(boring::x509::verify::X509VerifyFlags::CRL_CHECK);
        Ok(())
    }

    /// Whether the key of `certificate` is one of `pins`.
    fn matches(certificate: &boring::x509::X509Ref, pins: &[Vec<u8>]) -> bool {
        let Ok(der) = certificate.public_key().and_then(|key| key.public_key_to_der()) else { return false };
        let digest = soyokaze::helpers::sha256::SHA256::digest(&der);
        pins.iter().any(|pin| pin.as_slice() == digest.as_slice())
    }

    /// `connection`, when its server's key is one `--pinnedpubkey` names:
    /// for QUIC, whose context takes no verification callback. Nothing has
    /// been sent on it yet.
    ///
    /// # Errors
    ///
    /// [`Failure::SSL_PINNEDPUBKEYNOTMATCH`] when it is not, or cannot be
    /// told.
    pub async fn check_pin(operation: &Operation, connection: AnyConnection) -> Result<AnyConnection, Failure> {
        let Some(pinned) = &operation.pinned_public_key else { return Ok(connection) };
        let pins = TLSSetup::pins(pinned)?;
        let certificate = connection.security().peer_certificate.and_then(|der| boring::x509::X509::from_der(&der).ok());
        if certificate.is_some_and(|certificate| TLSSetup::matches(&certificate, &pins)) {
            return Ok(connection);
        }
        let mut connection = connection;
        connection.close().await;
        Err(Failure::new(Failure::SSL_PINNEDPUBKEYNOTMATCH, "SSL: public key does not match pinned public key"))
    }

    /// Reads a `--pinnedpubkey` value: `sha256//BASE64[;sha256//BASE64]...`,
    /// or a file holding a public key (PEM or DER), as the SHA-256 digests
    /// of the subject public key info to accept.
    ///
    /// # Errors
    ///
    /// [`Failure::SSL_PINNEDPUBKEYNOTMATCH`] for a value that cannot be read.
    pub fn pins(value: &str) -> Result<Vec<Vec<u8>>, Failure> {
        let fail = || Failure::new(Failure::SSL_PINNEDPUBKEYNOTMATCH, format!("bad --pinnedpubkey value {}", value));
        if value.starts_with("sha256//") {
            return value
                .split(';')
                .map(|pin| {
                    let encoded = pin.trim().strip_prefix("sha256//").ok_or_else(fail)?;
                    soyokaze::codecs::base64::Base64::decode(encoded).map_err(|_| fail())
                })
                .collect();
        }
        let octets = std::fs::read(value).map_err(|_| fail())?;
        let key = boring::pkey::PKey::public_key_from_pem(&octets).or_else(|_| boring::pkey::PKey::public_key_from_der(&octets)).map_err(|_| fail())?;
        let der = key.public_key_to_der().map_err(|_| fail())?;
        Ok(vec![soyokaze::helpers::sha256::SHA256::digest(&der).to_vec()])
    }
}
