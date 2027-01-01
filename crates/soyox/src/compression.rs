//! Choosing a content coding for a response, and the policy for which
//! responses are compressed at all.

use soyokaze::codecs::compression::Coding;
use soyokaze::{Compression, Headers, Response};

use crate::config::CompressionSection;

/// A request's `Accept-Encoding`, read once (RFC 9110 §12.5.3).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AcceptEncoding {
    /// Each coding named, with its quality.
    named: Vec<(String, f32)>,
    /// The quality of `*`, when it is listed.
    wildcard: Option<f32>,
    /// Whether the field was present at all.
    present: bool,
}

impl AcceptEncoding {
    /// The most entries read; a field listing more is read only that far.
    pub const MAX_ENTRIES: usize = 32;

    /// Reads the `Accept-Encoding` lines of `headers`.
    pub fn of(headers: &Headers) -> Self {
        let mut accept = Self::default();
        for value in headers.get_all("accept-encoding") {
            accept.present = true;
            for coding in Coding::list(value).take(Self::MAX_ENTRIES) {
                if coding.wildcard() {
                    accept.wildcard = Some(coding.quality);
                } else if !coding.token.is_empty() && accept.named.len() < Self::MAX_ENTRIES {
                    accept.named.push((coding.token.to_ascii_lowercase(), coding.quality));
                }
            }
        }
        accept
    }

    /// The quality the request gives `token` (`gzip`, `br`, ...): its own
    /// entry, else `*`'s, else zero. `x-gzip` counts as `gzip` (RFC 9110
    /// §8.4.1.3).
    pub fn quality(&self, token: &str) -> f32 {
        let named = self.named.iter().find(|(name, _)| name == token || (token == "gzip" && name == Compression::GZIP_ALIAS)).map(|(_, quality)| *quality);
        named.or(self.wildcard).unwrap_or(0.0)
    }

    /// The coding of `offered` to send: the one with the highest quality
    /// above zero, the earlier in `offered` at equal quality. `None` when
    /// none is acceptable, which includes an absent field: RFC 9110
    /// §12.5.3 would allow any coding then, but a client that asks for
    /// nothing is likelier one that cannot decode than one that did not
    /// bother.
    pub fn preferred(&self, offered: &[Compression]) -> Option<Compression> {
        if !self.present {
            return None;
        }
        let mut best: Option<(Compression, f32)> = None;
        for coding in offered {
            let quality = self.quality(coding.as_str());
            if quality > 0.0 && best.is_none_or(|(_, highest)| quality > highest) {
                best = Some((*coding, quality));
            }
        }
        best.map(|(coding, _)| coding)
    }
}

/// When soyox compresses a response itself.
#[derive(Debug, Clone, PartialEq)]
pub struct CompressionPolicy {
    /// Codings offered, preferred first at equal quality.
    pub codings: Vec<Compression>,
    /// Bodies known to be shorter than this are sent as they are.
    pub min_size: u64,
    /// Media types compressed; one ending in `/*` covers its whole type.
    pub types: Vec<String>,
}

impl CompressionPolicy {
    /// The policy a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for a coding this build cannot produce.
    pub fn from_section(section: &CompressionSection) -> Result<Self, String> {
        let codings = section.codings.iter().map(|name| Self::coding(name)).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { codings, min_size: section.min_size.0, types: section.types.iter().map(|kind| kind.to_ascii_lowercase()).collect() })
    }

    /// The coding called `name`, when this build can produce it.
    ///
    /// # Errors
    ///
    /// Returns a message for any other name.
    pub fn coding(name: &str) -> Result<Compression, String> {
        match Compression::parse(name) {
            Some(Compression::Auto) | None => Err(format!("{name:?} is not a content coding (zstd, br, gzip or deflate)")),
            Some(coding) if !coding.available() => Err(format!("{name:?} is not built into this soyox")),
            Some(coding) => Ok(coding),
        }
    }

    /// Whether `media` (a `Content-Type` value) is listed.
    pub fn covers(&self, media: &str) -> bool {
        let essence = media.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        self.types.iter().any(|kind| match kind.strip_suffix("/*") {
            Some(major) => essence.split_once('/').is_some_and(|(have, _)| have == major),
            None => *kind == essence,
        })
    }

    /// Whether `response` to a request is one to compress: it has content
    /// that is not already coded, partial or forbidden to be transformed
    /// (`Cache-Control: no-transform`, RFC 9111 §5.2.2.6), of a listed type,
    /// and not known to be under the minimum size. Says nothing about what
    /// the client accepts. A response to `HEAD` is judged as the `GET`
    /// would be, from its fields.
    pub fn eligible(&self, response: &Response, head: bool) -> bool {
        let headers = &response.headers;
        let bodyless = matches!(response.status_code, 100..=199 | 204 | 206 | 304) || (response.body.is_none() && !head);
        if bodyless || headers.contains("content-encoding") || headers.contains("content-range") {
            return false;
        }
        let no_transform =
            headers.get_all("cache-control").flat_map(|value| value.split(',')).any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"));
        if no_transform {
            return false;
        }
        let covered = headers.get("content-type").is_some_and(|media| self.covers(media));
        let length = response
            .body
            .as_ref()
            .and_then(soyokaze::Body::len)
            .map(|length| length as u64)
            .or_else(|| headers.get("content-length").and_then(|value| value.trim().parse().ok()));
        covered && length.is_none_or(|length| length >= self.min_size)
    }

    /// Compresses `response` if it is eligible and the client accepts one
    /// of the codings: the coding is left for the connection to apply as
    /// the body is sent, never holding it whole. An eligible response gets
    /// `Vary: Accept-Encoding` whether or not it is coded, since either way
    /// it was chosen by that field (RFC 9110 §12.5.5), and a strong `ETag`
    /// on a coded one is made weak, since the coded octets are a different
    /// representation (§8.8.3).
    pub fn apply(&self, response: &mut Response, accept: &AcceptEncoding, head: bool) {
        if !self.eligible(response, head) {
            return;
        }
        Vary::add(&mut response.headers, "accept-encoding");
        let Some(coding) = accept.preferred(&self.codings) else {
            return;
        };
        if head {
            // RFC 9110 §9.3.2: a HEAD gets the fields a GET would. There is
            // no body for the connection to code, so the fields coding would
            // set are set here.
            response.headers.set("content-encoding", coding.as_str());
            while response.headers.remove("content-length") {}
        } else {
            response.compression = Some(coding);
        }
        if let Some(tag) = response.headers.get("etag").filter(|tag| !tag.starts_with("W/")).map(|tag| format!("W/{tag}")) {
            response.headers.set("etag", tag);
        }
    }
}

/// The `Vary` field.
pub struct Vary;

impl Vary {
    /// Adds `name` to `headers`' `Vary` unless it, or `*`, is already there.
    pub fn add(headers: &mut Headers, name: &str) {
        let covered = headers.get_all("vary").flat_map(|value| value.split(',')).any(|token| {
            let token = token.trim();
            token == "*" || token.eq_ignore_ascii_case(name)
        });
        if !covered {
            headers.append("vary", name.to_owned());
        }
    }
}
