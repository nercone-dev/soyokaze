//! `--doh-url`: resolving names with DNS over HTTPS (RFC 8484).
//!
//! An `A` and an `AAAA` query (RFC 1035 §4.1, RFC 3596) are each `POST`ed as
//! `application/dns-message`, and the addresses in the answers are used.

use crate::failure::Failure;
use crate::operation::Operation;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The DNS over HTTPS resolver.
pub struct DoH;

impl DoH {
    /// Record type `A`.
    pub const A: u16 = 1;
    /// Record type `AAAA`.
    pub const AAAA: u16 = 28;
    /// The longest answer read.
    pub const MAX_ANSWER: u64 = 64 * 1024;

    /// A query for `name` and `kind`, with ID 0 as RFC 8484 §4.1 asks.
    ///
    /// # Errors
    ///
    /// A label longer than 63 octets or a name longer than 255.
    pub fn query(name: &str, kind: u16) -> Result<Vec<u8>, Failure> {
        let mut message = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut length = 0;
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(Failure::new(Failure::COULDNT_RESOLVE_HOST, format!("bad name {}", name)));
            }
            length += label.len() + 1;
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        if length > 254 {
            return Err(Failure::new(Failure::COULDNT_RESOLVE_HOST, format!("name too long: {}", name)));
        }
        message.push(0);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        Ok(message)
    }

    /// The addresses in an answer.
    pub fn addresses(answer: &[u8]) -> Vec<IpAddr> {
        let read16 = |at: usize| -> Option<u16> { Some(u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?])) };
        let skip_name = |mut at: usize| -> Option<usize> {
            loop {
                let length = *answer.get(at)?;
                if length & 0xc0 == 0xc0 {
                    return Some(at + 2);
                }
                if length == 0 {
                    return Some(at + 1);
                }
                at += 1 + usize::from(length);
            }
        };
        let mut found = Vec::new();
        let (Some(flags), Some(questions), Some(answers)) = (read16(2), read16(4), read16(6)) else { return found };
        if flags & 0x000f != 0 {
            return found;
        }
        let mut at = 12;
        for _ in 0..questions {
            let Some(next) = skip_name(at) else { return found };
            at = next + 4;
        }
        for _ in 0..answers {
            let Some(next) = skip_name(at) else { return found };
            let (Some(kind), Some(length)) = (read16(next), read16(next + 8)) else { return found };
            let data = next + 10;
            let Some(rdata) = answer.get(data..data + usize::from(length)) else { return found };
            match (kind, rdata.len()) {
                (DoH::A, 4) => found.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
                (DoH::AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    found.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
            at = data + usize::from(length);
        }
        found
    }

    /// Resolves `host` through the server at `url`.
    ///
    /// # Errors
    ///
    /// The server could not be reached, refused, or knew no address.
    pub async fn resolve(url: &str, host: &str, port: u16, operation: &Operation) -> Result<Vec<SocketAddr>, Failure> {
        let mut config = soyokaze::ClientConfig { cookies: false, hsts: false, ..soyokaze::ClientConfig::default() };
        config.retry = soyokaze::RetryPolicy::default();
        let client = soyokaze::Client::new(config);
        if operation.doh_insecure {
            crate::tls::TLSSetup::install_insecure(&client).map_err(|error| Failure::new(Failure::SSL_CONNECT_ERROR, error))?;
        }
        let mut addresses = Vec::new();
        let kinds: &[u16] = match operation.ip_version {
            Some(4) => &[DoH::A],
            Some(6) => &[DoH::AAAA],
            _ => &[DoH::AAAA, DoH::A],
        };
        for &kind in kinds {
            let query = DoH::query(host, kind)?;
            let request = soyokaze::Request::new(soyokaze::Method::POST, url)
                .with_header("content-type", "application/dns-message")
                .with_header("accept", "application/dns-message")
                .with_body(query);
            let mut response = client.send(request).await.map_err(|error| Failure::new(Failure::COULDNT_RESOLVE_HOST, error.to_string()))?;
            if response.status_code != 200 {
                continue;
            }
            let body = response.bytes().await.map_err(|error| Failure::new(Failure::COULDNT_RESOLVE_HOST, error.to_string()))?;
            addresses.extend(DoH::addresses(&body).into_iter().map(|address| SocketAddr::new(address, port)));
        }
        if addresses.is_empty() {
            return Err(Failure::new(Failure::COULDNT_RESOLVE_HOST, "no address"));
        }
        Ok(addresses)
    }
}
