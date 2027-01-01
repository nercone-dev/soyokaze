//! Allowing and denying clients by address.

use std::net::IpAddr;

use soyokaze::IPNetwork;

use crate::config::AccessSection;

/// Which client addresses a route serves.
///
/// A denied network wins over everything; when any network is allowed,
/// every address outside the allowed ones is denied. A client whose
/// address is not known (a Unix socket peer, or a forwarded chain that does
/// not resolve) is denied whenever any list is set, since it can be shown
/// neither inside an allowed network nor outside a denied one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IPAccess {
    /// Networks allowed.
    pub allow: Vec<IPNetwork>,
    /// Networks denied.
    pub deny: Vec<IPNetwork>,
}

impl IPAccess {
    /// The lists a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for an entry that is not an address or CIDR network.
    pub fn from_section(section: &AccessSection) -> Result<Self, String> {
        let parse = |entries: &[String]| {
            entries.iter().map(|entry| IPNetwork::parse(entry).map_err(|error| format!("{entry:?}: {error}"))).collect::<Result<Vec<_>, _>>()
        };
        Ok(Self { allow: parse(&section.allow)?, deny: parse(&section.deny)? })
    }

    /// Whether a client at `address` is served.
    pub fn permits(&self, address: Option<IpAddr>) -> bool {
        let Some(address) = address else {
            return self.allow.is_empty() && self.deny.is_empty();
        };
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            v4 => v4,
        };
        if self.deny.iter().any(|network| network.contains(address)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|network| network.contains(address))
    }
}
