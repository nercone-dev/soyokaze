//! `--help`, `--manual` and `--version`.
//!
//! The option summaries are curl's own (`curl --help`), so that the help of
//! a curl-compatible tool describes the same options in the same words; curl
//! is distributed under a permissive license that allows this, see
//! `crates/soyocurl/README.md`.

/// The texts soyocurl prints about itself.
pub struct Help;

impl Help {
    /// `--help` without a subject.
    const SHORT: &'static str = include_str!("help_short.txt");
    /// `--help all`.
    const ALL: &'static str = include_str!("help_all.txt");
    /// `--help category`.
    const CATEGORIES: &'static str = include_str!("help_categories.txt");
    /// Each category's options, each block starting with `@@ NAME`.
    const BY_CATEGORY: &'static str = include_str!("help_by_category.txt");

    /// The version of curl whose command line this one accepts.
    pub const CURL_COMPATIBLE: &'static str = "8.24.0";

    /// The `User-Agent` sent by default.
    pub fn user_agent() -> String {
        format!("soyocurl/{}", env!("CARGO_PKG_VERSION"))
    }

    /// The first line of `--version`.
    pub fn version_line() -> String {
        format!("soyocurl {} (compatible with curl {}) Soyokaze/{} BoringSSL", env!("CARGO_PKG_VERSION"), Help::CURL_COMPATIBLE, env!("CARGO_PKG_VERSION"))
    }

    /// The whole of `--version`.
    pub fn version() -> String {
        format!(
            "{}\nProtocols: file http https ipfs ipns ws wss\nFeatures: alt-svc AsynchDNS brotli HSTS HTTP2 HTTP3 HTTPS-proxy IPv6 Largefile libz SSL threadsafe UnixSockets zstd\n",
            Help::version_line()
        )
    }

    /// The text for `--help SUBJECT`, or `None` for a subject that is not a
    /// category, `all`, `category` or an option.
    pub fn text(subject: Option<&str>) -> Option<String> {
        let Some(subject) = subject else { return Some(Help::SHORT.to_string()) };
        match subject {
            "all" => return Some(Help::ALL.to_string()),
            "category" => return Some(Help::CATEGORIES.to_string()),
            _ => {}
        }
        let marker = format!("@@ {}\n", subject.to_ascii_lowercase());
        if let Some(start) = Help::BY_CATEGORY.find(&marker) {
            let body = &Help::BY_CATEGORY[start + marker.len()..];
            let end = body.find("\n@@ ").map_or(body.len(), |end| end + 1);
            return Some(body[..end].to_string());
        }
        let name = subject.trim_start_matches('-');
        let line = Help::ALL.lines().find(|line| {
            let trimmed = line.trim_start();
            let long = trimmed.split_once("--").map(|(_, rest)| rest.split([' ', '<']).next().unwrap_or(""));
            long == Some(name) || (name.len() == 1 && trimmed.starts_with(&format!("-{},", name)))
        })?;
        Some(format!("{}\n", line))
    }

    /// `--manual`: soyocurl carries no manual of its own; this says where
    /// to read one.
    pub fn manual() -> String {
        format!(
            "{}\n\nsoyocurl accepts curl {}'s command line. Its options mean what curl's manual says they mean;\nsee https://curl.se/docs/manpage.html, and crates/soyocurl/README.md for what this build does not do.\n",
            Help::version_line(),
            Help::CURL_COMPATIBLE
        )
    }
}
