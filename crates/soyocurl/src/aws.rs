//! `--aws-sigv4`: AWS Signature Version 4 request signing, as curl does it
//! (`lib/http_aws_sigv4.c`), for AWS and the services that copy it.
//!
//! The argument is `provider1[:provider2[:region[:service]]]`. `provider1`
//! names the algorithm (`AWS4-HMAC-SHA256`) and `provider2` the date header
//! (`X-Amz-Date`); region and service default to the host's
//! `service.region.provider.com`. The access key and secret come from `-u`.

use soyokaze::helpers::sha256::SHA256;

/// The SigV4 signer.
pub struct AWSSigner {
    /// `provider1`, lower case.
    pub provider1: String,
    /// `provider2`, lower case.
    pub provider2: String,
    /// The region.
    pub region: String,
    /// The service.
    pub service: String,
}

impl AWSSigner {
    /// Reads an `--aws-sigv4` argument for a request to `host`.
    pub fn parse(argument: &str, host: &str) -> Option<AWSSigner> {
        let mut parts = argument.split(':');
        let provider1 = parts.next().filter(|part| !part.is_empty())?.to_ascii_lowercase();
        let provider2 = parts.next().filter(|part| !part.is_empty()).map_or_else(|| provider1.clone(), str::to_ascii_lowercase);
        let labels: Vec<&str> = host.split('.').collect();
        let region = parts.next().filter(|part| !part.is_empty()).map(str::to_string).or_else(|| (labels.len() >= 4).then(|| labels[1].to_string()))?;
        let service = parts.next().filter(|part| !part.is_empty()).map(str::to_string).or_else(|| (labels.len() >= 3).then(|| labels[0].to_string()))?;
        Some(AWSSigner { provider1, provider2, region, service })
    }

    /// What stands for the hash of a body that is not signed.
    pub const UNSIGNED: &'static str = "UNSIGNED-PAYLOAD";
    /// The field S3 takes the body's hash in.
    pub const CONTENT_HASH: &'static str = "x-amz-content-sha256";

    /// Whether the service takes [`AWSSigner::UNSIGNED`] for the hash of a
    /// body: only S3 does.
    pub fn unsigned_allowed(&self) -> bool {
        self.provider2 == "amz" && self.service == "s3"
    }

    /// HMAC-SHA256 (RFC 2104).
    pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..32].copy_from_slice(&SHA256::digest(key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = SHA256::new();
        inner.update(&block.map(|byte| byte ^ 0x36));
        inner.update(message);
        let inner = inner.finish();
        let mut outer = SHA256::new();
        outer.update(&block.map(|byte| byte ^ 0x5c));
        outer.update(&inner);
        outer.finish()
    }

    /// Lower-case hex.
    pub fn hex(octets: &[u8]) -> String {
        octets.iter().map(|byte| format!("{:02x}", byte)).collect()
    }

    /// The query in canonical form: each pair URI-encoded and sorted.
    pub fn canonical_query(query: &str) -> String {
        let mut pairs: Vec<(String, String)> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let decode = |text: &str| soyokaze::codecs::percent::Percent::decode(text.as_bytes());
                (crate::variables::Variables::url_escape(&decode(name)), crate::variables::Variables::url_escape(&decode(value)))
            })
            .collect();
        pairs.sort();
        pairs.into_iter().map(|(name, value)| format!("{}={}", name, value)).collect::<Vec<_>>().join("&")
    }

    /// The headers to add for a request, `Authorization` last: `(name,
    /// value)` pairs. `headers` are the fields already on the request,
    /// which are signed too, and `payload_hash` is the body's SHA-256 in hex,
    /// or [`AWSSigner::UNSIGNED`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        method: &str,
        host: &str,
        target: &str,
        headers: &[(String, String)],
        payload_hash: &str,
        access: &str,
        secret: &str,
        now: std::time::SystemTime,
    ) -> Vec<(String, String)> {
        let seconds = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        let (year, month, day) = crate::writeout::WriteOut::civil(seconds.div_euclid(86_400));
        let in_day = seconds.rem_euclid(86_400);
        let date = format!("{:04}{:02}{:02}", year, month + 1, day);
        let stamp = format!("{}T{:02}{:02}{:02}Z", date, in_day / 3600, (in_day / 60) % 60, in_day % 60);
        let date_header = format!("x-{}-date", self.provider2);
        let mut added: Vec<(String, String)> = vec![(date_header.clone(), stamp.clone())];
        if self.unsigned_allowed() && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(AWSSigner::CONTENT_HASH)) {
            added.push((AWSSigner::CONTENT_HASH.to_string(), payload_hash.to_string()));
        }
        let mut signed: Vec<(String, String)> =
            headers.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string())).filter(|(name, _)| name != "authorization").collect();
        if !signed.iter().any(|(name, _)| name == "host") {
            signed.push(("host".to_string(), host.to_string()));
        }
        signed.extend(added.iter().cloned());
        signed.sort();
        let names: Vec<&str> = signed.iter().map(|(name, _)| name.as_str()).collect();
        let canonical_headers: String = signed.iter().map(|(name, value)| format!("{}:{}\n", name, value)).collect();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let request = format!("{}\n{}\n{}\n{}\n{}\n{}", method, path, AWSSigner::canonical_query(query), canonical_headers, names.join(";"), payload_hash);
        let algorithm = format!("{}4-HMAC-SHA256", self.provider1.to_ascii_uppercase());
        let scope = format!("{}/{}/{}/{}4_request", date, self.region, self.service, self.provider1);
        let to_sign = format!("{}\n{}\n{}\n{}", algorithm, stamp, scope, AWSSigner::hex(&SHA256::digest(request.as_bytes())));
        let mut key = AWSSigner::hmac(format!("{}4{}", self.provider1.to_ascii_uppercase(), secret).as_bytes(), date.as_bytes());
        key = AWSSigner::hmac(&key, self.region.as_bytes());
        key = AWSSigner::hmac(&key, self.service.as_bytes());
        key = AWSSigner::hmac(&key, format!("{}4_request", self.provider1).as_bytes());
        let signature = AWSSigner::hex(&AWSSigner::hmac(&key, to_sign.as_bytes()));
        added.push((
            "authorization".to_string(),
            format!("{} Credential={}/{}, SignedHeaders={}, Signature={}", algorithm, access, scope, names.join(";"), signature),
        ));
        added
    }
}
