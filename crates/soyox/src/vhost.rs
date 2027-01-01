//! Choosing the virtual host a request is for, by its host.
//!
//! The host is the request's `Host` field (HTTP/1.1) or `:authority`
//! (HTTP/2, HTTP/3), which Soyokaze presents the same way. It is compared
//! without its port, without a trailing dot, and without regard to case
//! (RFC 9110 §4.2.3). An exact name wins over a wildcard; among wildcards
//! the longest suffix wins; and a host no name covers goes to the
//! listener's default server, if it has one. Without one the request is
//! answered `421 Misdirected Request` (RFC 9110 §15.5.20): soyox is not
//! the server for that host, and the status tells an HTTP/2 or HTTP/3
//! client that reused a connection for another host to open a new one.

use std::collections::HashMap;

/// A host name a virtual host answers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    /// The name itself.
    Exact(String),
    /// `*.suffix`: any name ending in `.suffix`, with one or more labels
    /// before it. Unlike a certificate's wildcard this covers deeper names
    /// too, as a virtual host for a whole domain usually means to.
    Wildcard(String),
}

impl HostPattern {
    /// Reads a name as a configuration writes it.
    ///
    /// # Errors
    ///
    /// Returns a message for a name that is not a DNS name (letters, digits,
    /// hyphens, underscores and dots; an IP literal is taken as it is), or
    /// one with a `*` anywhere but as its whole first label.
    pub fn parse(name: &str) -> Result<Self, String> {
        let lowered = name.trim_end_matches('.').to_ascii_lowercase();
        let (wildcard, rest) = match lowered.strip_prefix("*.") {
            Some(rest) => (true, rest.to_owned()),
            None => (false, lowered),
        };

        if rest.parse::<std::net::IpAddr>().is_ok() && !wildcard {
            return Ok(Self::Exact(rest));
        }
        let bracketed = rest.strip_prefix('[').and_then(|inner| inner.strip_suffix(']')).is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
        if bracketed && !wildcard {
            return Ok(Self::Exact(rest));
        }

        let valid = !rest.is_empty()
            && rest.len() <= 253
            && rest.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && label.bytes().all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_')
            });
        if !valid {
            return Err(format!("{name:?} is not a host name (or a `*.` wildcard of one)"));
        }

        Ok(if wildcard { Self::Wildcard(rest) } else { Self::Exact(rest) })
    }

    /// The host a request names, as it is compared: without its port, its
    /// trailing dot, and lowercased. `None` for a request that names none.
    pub fn of_request(host: Option<&str>) -> Option<String> {
        let host = host?.trim();
        let name = match host.strip_prefix('[') {
            Some(inner) => format!("[{}]", inner.split_once(']').map_or(inner, |(address, _)| address)),
            None => host.rsplit_once(':').map_or(host, |(name, port)| if port.bytes().all(|octet| octet.is_ascii_digit()) { name } else { host }).to_owned(),
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        (!name.is_empty()).then_some(name)
    }

    /// The port a request's host names, if it names one.
    pub fn port_of_request(host: &str) -> Option<u16> {
        let after = match host.strip_prefix('[') {
            Some(inner) => inner.split_once(']')?.1,
            None => host,
        };
        after.rsplit_once(':')?.1.parse().ok()
    }
}

/// The virtual hosts of one listener, each a `T`.
#[derive(Debug, Clone)]
pub struct VirtualHosts<T> {
    exact: HashMap<String, usize>,
    /// Wildcard suffixes, longest first.
    wildcards: Vec<(String, usize)>,
    default: Option<usize>,
    hosts: Vec<T>,
}

impl<T> Default for VirtualHosts<T> {
    fn default() -> Self {
        Self { exact: HashMap::new(), wildcards: Vec::new(), default: None, hosts: Vec::new() }
    }
}

impl<T> VirtualHosts<T> {
    /// No virtual hosts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a virtual host answering `patterns`, and every host no other
    /// covers when `default`.
    ///
    /// # Errors
    ///
    /// Returns a message when a name is already another virtual host's, or
    /// when there is already a default.
    pub fn add(&mut self, patterns: &[HostPattern], default: bool, host: T) -> Result<(), String> {
        let index = self.hosts.len();
        for pattern in patterns {
            match pattern {
                HostPattern::Exact(name) => {
                    if self.exact.insert(name.clone(), index).is_some() {
                        return Err(format!("{name:?} is named by two servers on the same listener"));
                    }
                }
                HostPattern::Wildcard(suffix) => {
                    if self.wildcards.iter().any(|(known, _)| known == suffix) {
                        return Err(format!("\"*.{suffix}\" is named by two servers on the same listener"));
                    }
                    self.wildcards.push((suffix.clone(), index));
                }
            }
        }
        if default {
            if self.default.is_some() {
                return Err("two servers are the default on the same listener".into());
            }
            self.default = Some(index);
        }
        self.wildcards.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        self.hosts.push(host);
        Ok(())
    }

    /// The virtual host for a request whose host is `host`, as
    /// [`HostPattern::of_request`] gives it.
    pub fn find(&self, host: Option<&str>) -> Option<&T> {
        let index = host.and_then(|host| {
            self.exact.get(host).copied().or_else(|| {
                self.wildcards
                    .iter()
                    .find(|(suffix, _)| {
                        host.len() > suffix.len() + 1 && host.ends_with(suffix.as_str()) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                    })
                    .map(|(_, index)| *index)
            })
        });
        self.hosts.get(index.or(self.default)?)
    }

    /// Every virtual host, in the order added.
    pub fn hosts(&self) -> &[T] {
        &self.hosts
    }
}
