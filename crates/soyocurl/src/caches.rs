//! The files `--hsts` and `--alt-svc` keep between runs, in curl's formats.
//!
//! An HSTS file holds one host per line, with a leading `.` when
//! subdomains are included, and the expiry in quotes (`example.com
//! "20261231 00:00:00"`). An Alt-Svc file holds one alternative per line:
//! `ALPN HOST PORT ALPN HOST PORT "EXPIRY" PERSIST PRIORITY`.

use std::time::{SystemTime, UNIX_EPOCH};

/// The clock and the time format the cache files use.
pub struct CacheTime;

impl CacheTime {
    /// The current Unix time.
    pub fn now() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs() as i64).unwrap_or(0)
    }

    /// Reads curl's `"YYYYMMDD HH:MM:SS"` (or `unlimited`).
    pub fn read(text: &str) -> Option<i64> {
        let text = text.trim_matches('"');
        if text == "unlimited" {
            return Some(i64::MAX);
        }
        crate::dates::Dates::parse(text).or_else(|| {
            let (date, time) = text.split_once(' ')?;
            if date.len() != 8 {
                return None;
            }
            crate::dates::Dates::parse(&format!("{}-{}-{} {} GMT", &date[..4], &date[4..6], &date[6..], time)).or_else(|| {
                let year: i64 = date[..4].parse().ok()?;
                let month: u8 = date[4..6].parse::<u8>().ok()?.checked_sub(1)?;
                let day: u32 = date[6..].parse().ok()?;
                let mut parts = time.split(':').map(|part| part.parse::<i64>().unwrap_or(0));
                let seconds = parts.next()? * 3600 + parts.next().unwrap_or(0) * 60 + parts.next().unwrap_or(0);
                Some(crate::dates::Dates::days(year, month, day) * 86_400 + seconds)
            })
        })
    }

    /// Writes curl's `"YYYYMMDD HH:MM:SS"`.
    pub fn write(seconds: i64) -> String {
        if seconds == i64::MAX {
            return "\"unlimited\"".to_string();
        }
        let (year, month, day) = crate::writeout::WriteOut::civil(seconds.div_euclid(86_400));
        let in_day = seconds.rem_euclid(86_400);
        format!("\"{:04}{:02}{:02} {:02}:{:02}:{:02}\"", year, month + 1, day, in_day / 3600, (in_day / 60) % 60, in_day % 60)
    }
}

/// Writing the files kept between runs, which hold cookies among others.
pub struct CacheFile;

impl CacheFile {
    /// Replaces the content of the file at `path` with `text`, whole or not
    /// at all: it is written beside it and moved into place, keeping the
    /// file's mode, so an interrupted run or a full disk loses nothing. What
    /// is not a regular file, or lies where no file can be made, is written
    /// to directly.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn write(path: &str, text: &str) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // A link stays, and what it leads to is replaced.
        let target = match std::fs::canonicalize(path) {
            Ok(target) if target.is_file() => target,
            _ => return std::fs::write(path, text),
        };
        let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        let mut name = target.clone().into_os_string();
        name.push(format!(".{}.tmp", std::process::id()));
        let beside = std::path::PathBuf::from(name);
        let Ok(mut file) = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600 | mode).open(&beside) else {
            return std::fs::write(path, text);
        };
        let moved = file.write_all(text.as_bytes()).and_then(|()| std::fs::rename(&beside, &target));
        if moved.is_err() {
            let _ = std::fs::remove_file(&beside);
        }
        moved
    }
}

/// One known HSTS host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HSTSEntry {
    /// The host, lower case.
    pub host: String,
    /// `includeSubDomains`.
    pub include_subdomains: bool,
    /// When it expires, in Unix seconds.
    pub expires: i64,
}

/// The `--hsts` cache.
#[derive(Clone, Debug, Default)]
pub struct HSTSCache {
    /// The hosts.
    pub entries: Vec<HSTSEntry>,
    /// The file, if one was given (an empty name keeps the cache in memory).
    pub path: Option<String>,
}

impl HSTSCache {
    /// The most hosts kept.
    pub const MAX_ENTRIES: usize = 10_000;

    /// Reads the file at `path`, if it exists.
    pub fn load(path: &str) -> HSTSCache {
        let mut cache = HSTSCache { entries: Vec::new(), path: if path.is_empty() { None } else { Some(path.to_string()) } };
        let Ok(octets) = std::fs::read(path) else { return cache };
        let text = String::from_utf8_lossy(&octets);
        let current = CacheTime::now();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((host, expiry)) = line.split_once(' ') else { continue };
            let Some(expires) = CacheTime::read(expiry.trim()) else { continue };
            if expires <= current || cache.entries.len() >= HSTSCache::MAX_ENTRIES {
                continue;
            }
            let include_subdomains = host.starts_with('.');
            cache.entries.push(HSTSEntry { host: host.trim_start_matches('.').to_ascii_lowercase(), include_subdomains, expires });
        }
        cache
    }

    /// Whether `host` is to be reached over HTTPS only (RFC 6797 §8.2).
    pub fn applies(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let current = CacheTime::now();
        self.entries
            .iter()
            .any(|entry| entry.expires > current && (entry.host == host || (entry.include_subdomains && host.ends_with(&format!(".{}", entry.host)))))
    }

    /// Learns from a `Strict-Transport-Security` field received over HTTPS
    /// (RFC 6797 §8.1); `max-age=0` forgets the host. IP addresses are
    /// ignored (§8.1.1).
    pub fn learn(&mut self, host: &str, value: &str) {
        if host.parse::<std::net::IpAddr>().is_ok() {
            return;
        }
        let Some(policy) = soyokaze::HSTSPolicy::parse(value) else { return };
        let host = host.to_ascii_lowercase();
        self.entries.retain(|entry| entry.host != host);
        if policy.max_age > 0 && self.entries.len() < HSTSCache::MAX_ENTRIES {
            self.entries.push(HSTSEntry { host, include_subdomains: policy.include_subdomains, expires: CacheTime::now().saturating_add(policy.max_age) });
        }
    }

    /// Writes the file back, if there is one.
    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut out = String::from("# Your HSTS cache. https://curl.se/docs/hsts.html\n# This file was generated by soyocurl! Edit at your own risk.\n");
        for entry in &self.entries {
            out.push_str(&format!("{}{} {}\n", if entry.include_subdomains { "." } else { "" }, entry.host, CacheTime::write(entry.expires)));
        }
        if CacheFile::write(path, &out).is_err() {
            crate::report::Report::warn(&format!("Failed to save HSTS cache to {}", path));
        }
    }
}

/// One alternative service known for an origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AltEntry {
    /// The origin's ALPN (`h1`, `h2`).
    pub from_alpn: String,
    /// The origin's host.
    pub from_host: String,
    /// The origin's port.
    pub from_port: u16,
    /// The alternative's ALPN (`h3`).
    pub to_alpn: String,
    /// The alternative's host.
    pub to_host: String,
    /// The alternative's port.
    pub to_port: u16,
    /// When it expires, in Unix seconds.
    pub expires: i64,
    /// `persist=1`.
    pub persist: bool,
}

/// The `--alt-svc` cache.
#[derive(Clone, Debug, Default)]
pub struct AltSvcCache {
    /// The alternatives.
    pub entries: Vec<AltEntry>,
    /// The file, if one was given.
    pub path: Option<String>,
}

impl AltSvcCache {
    /// The most alternatives kept.
    pub const MAX_ENTRIES: usize = 5_000;

    /// Reads the file at `path`, if it exists.
    pub fn load(path: &str) -> AltSvcCache {
        let mut cache = AltSvcCache { entries: Vec::new(), path: if path.is_empty() { None } else { Some(path.to_string()) } };
        let Ok(octets) = std::fs::read(path) else { return cache };
        let text = String::from_utf8_lossy(&octets);
        let current = CacheTime::now();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (head, rest) = match line.split_once('"') {
                Some((head, rest)) => (head, rest),
                None => continue,
            };
            let Some((expiry, tail)) = rest.split_once('"') else { continue };
            let fields: Vec<&str> = head.split_whitespace().collect();
            if fields.len() != 6 {
                continue;
            }
            let (Ok(from_port), Ok(to_port)) = (fields[2].parse(), fields[5].parse()) else { continue };
            let Some(expires) = CacheTime::read(expiry) else { continue };
            if expires <= current || cache.entries.len() >= AltSvcCache::MAX_ENTRIES {
                continue;
            }
            let persist = tail.split_whitespace().next() == Some("1");
            cache.entries.push(AltEntry {
                from_alpn: fields[0].into(),
                from_host: fields[1].to_ascii_lowercase(),
                from_port,
                to_alpn: fields[3].into(),
                to_host: fields[4].to_ascii_lowercase(),
                to_port,
                expires,
                persist,
            });
        }
        cache
    }

    /// An unexpired `h3` alternative for `host:port`.
    pub fn h3(&self, host: &str, port: u16) -> Option<&AltEntry> {
        let current = CacheTime::now();
        self.entries
            .iter()
            .find(|entry| entry.expires > current && entry.to_alpn == "h3" && entry.from_port == port && entry.from_host.eq_ignore_ascii_case(host))
    }

    /// Learns from an `Alt-Svc` field (RFC 7838 §3) received from
    /// `host:port` over `alpn`.
    pub fn learn(&mut self, alpn: &str, host: &str, port: u16, value: &str) {
        let Ok(field) = soyokaze::altsvc::AltSvc::parse(value) else { return };
        let host = host.to_ascii_lowercase();
        self.entries.retain(|entry| !(entry.from_host == host && entry.from_port == port));
        let soyokaze::altsvc::AltSvc::Services(services) = field else { return };
        let current = CacheTime::now();
        for service in services {
            if self.entries.len() >= AltSvcCache::MAX_ENTRIES {
                break;
            }
            self.entries.push(AltEntry {
                from_alpn: alpn.to_string(),
                from_host: host.clone(),
                from_port: port,
                to_alpn: service.protocol.clone(),
                to_host: service.host.clone().unwrap_or_else(|| host.clone()),
                to_port: service.port,
                expires: current.saturating_add(service.max_age as i64),
                persist: service.persist,
            });
        }
    }

    /// Writes the file back, if there is one.
    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut out = String::from("# Your alt-svc cache. https://curl.se/docs/alt-svc.html\n# This file was generated by soyocurl! Edit at your own risk.\n");
        for entry in &self.entries {
            out.push_str(&format!(
                "{} {} {} {} {} {} {} {} 0\n",
                entry.from_alpn,
                entry.from_host,
                entry.from_port,
                entry.to_alpn,
                entry.to_host,
                entry.to_port,
                CacheTime::write(entry.expires),
                u8::from(entry.persist)
            ));
        }
        if CacheFile::write(path, &out).is_err() {
            crate::report::Report::warn(&format!("Failed to save alt-svc cache to {}", path));
        }
    }
}
