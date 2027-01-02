//! The PROXY protocol: a load balancer telling the server whom a connection
//! is really from.
//!
//! A TCP load balancer that does not speak HTTP cannot add a `Forwarded`
//! field, so HAProxy's PROXY protocol has it write one line (version 1) or
//! one binary block (version 2) at the start of the connection instead,
//! before anything the client sent. The specification is
//! <https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt>.
//!
//! [`ProxyHeader`] reads and writes the header itself. [`ProxyProtocol`] is
//! a server's setting for it: once turned on for a port, **every**
//! connection must begin with a header — the specification forbids guessing
//! whether one is there — and one that does not, or sends one that does not
//! parse, or takes too long, is closed. [`Rewind`] puts back whatever was
//! read past the header, so TLS and HTTP start where the header ended.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::errors::Error;
use crate::forwarded::TrustedProxies;
use crate::helpers::sync;
use crate::types::ConnectionID;
use crate::versions::connection::Transport;
use crate::versions::negotiation::Incoming;

/// What a PROXY header says: version, whether it relays a connection, and
/// the addresses of the connection it relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHeader {
    /// 1 for the text form, 2 for the binary one.
    pub version: u8,
    /// Whether the header relays a client's connection (`PROXY`), rather
    /// than being the load balancer's own (`LOCAL` in version 2, `UNKNOWN`
    /// in version 1). Without it the addresses mean nothing, and the
    /// connection's own are used (§2.1, §2.2).
    pub relayed: bool,
    /// The client's address and port.
    pub source: Option<SocketAddr>,
    /// The address and port the client connected to.
    pub destination: Option<SocketAddr>,
    /// Version 2's type-length-value records, as `(type, value)`, in order.
    /// Empty for a header read that relays nothing, whose block is discarded
    /// (§2.2).
    pub tlvs: Vec<(u8, Bytes)>,
}

impl ProxyHeader {
    /// The twelve octets every version 2 header starts with (§2.2).
    pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
    /// The longest version 1 header, its CRLF included (§2.1).
    pub const V1_MAX: usize = 107;
    /// The type of version 2's CRC-32C record (§2.2.5).
    pub const PP2_TYPE_CRC32C: u8 = 0x03;

    /// Reads a header from the start of `input`.
    ///
    /// `Ok(None)` when `input` is a prefix of a header that is not complete
    /// yet; otherwise the header and how many octets it took. `max` bounds a
    /// version 2 header as a whole.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for octets that cannot begin either
    /// version, a version 1 line that breaks its grammar or runs past
    /// [`ProxyHeader::V1_MAX`], a version 2 block with an unknown version,
    /// command, family or transport, addresses too short for their family,
    /// a TLV that overruns the block, or a CRC-32C that does not match; and
    /// [`Error::Limit`] for a version 2 header longer than `max`.
    pub fn parse(input: &[u8], max: usize) -> Result<Option<(Self, usize)>, Error> {
        let signature = input.len().min(Self::SIGNATURE.len());
        if input[..signature] == Self::SIGNATURE[..signature] {
            return match input.len() >= Self::SIGNATURE.len() {
                true => Self::parse_v2(input, max),
                false => Ok(None),
            };
        }

        let prefix = input.len().min(6);
        if input[..prefix] == b"PROXY "[..prefix] {
            return Self::parse_v1(input);
        }

        Err(Error::Protocol("the connection did not start with a PROXY header".into()))
    }

    fn parse_v1(input: &[u8]) -> Result<Option<(Self, usize)>, Error> {
        let window = &input[..input.len().min(Self::V1_MAX)];
        let Some(end) = window.windows(2).position(|pair| pair == b"\r\n") else {
            return match input.len() >= Self::V1_MAX {
                true => Err(Error::Protocol("a PROXY line runs past 107 octets".into())),
                false => Ok(None),
            };
        };

        let invalid = || Error::Protocol("a PROXY line does not follow its grammar".into());

        // §2.1: whatever follows UNKNOWN is to be ignored, so it is not read
        // as text either.
        if input[..end].strip_prefix(b"PROXY UNKNOWN").is_some_and(|rest| rest.is_empty() || rest.starts_with(b" ")) {
            return Ok(Some((Self { version: 1, relayed: false, source: None, destination: None, tlvs: Vec::new() }, end + 2)));
        }

        let line = std::str::from_utf8(&input[..end]).map_err(|_| invalid())?;
        let mut words = line.split(' ');

        if words.next() != Some("PROXY") {
            return Err(invalid());
        }

        let family = words.next().ok_or_else(invalid)?;
        let parts: Vec<&str> = words.collect();
        let [source, destination, source_port, destination_port] = parts.as_slice() else {
            return Err(invalid());
        };

        let address = |text: &str| -> Result<IpAddr, Error> {
            match family {
                "TCP4" => text.parse::<Ipv4Addr>().map(IpAddr::V4).map_err(|_| invalid()),
                "TCP6" => text.parse::<Ipv6Addr>().map(IpAddr::V6).map_err(|_| invalid()),
                _ => Err(invalid()),
            }
        };

        // §2.1: a port is a decimal number of up to five digits, 0 to 65535.
        let port = |text: &str| -> Result<u16, Error> {
            if text.is_empty() || text.len() > 5 || !text.bytes().all(|octet| octet.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
                return Err(invalid());
            }
            text.parse::<u16>().map_err(|_| invalid())
        };

        let header = Self {
            version: 1,
            relayed: true,
            source: Some(SocketAddr::new(address(source)?, port(source_port)?)),
            destination: Some(SocketAddr::new(address(destination)?, port(destination_port)?)),
            tlvs: Vec::new(),
        };

        Ok(Some((header, end + 2)))
    }

    fn parse_v2(input: &[u8], max: usize) -> Result<Option<(Self, usize)>, Error> {
        if input.len() < 16 {
            return Ok(None);
        }

        let length = usize::from(u16::from_be_bytes([input[14], input[15]]));
        let total = 16 + length;
        if total > max {
            return Err(Error::Limit(format!("a PROXY header of {total} octets is longer than {max}")));
        }

        if input.len() < total {
            return Ok(None);
        }

        let version = input[12] >> 4;
        let command = input[12] & 0x0f;
        if version != 2 {
            return Err(Error::Protocol(format!("PROXY protocol version {version} is not one this end reads")));
        }

        let relayed = match command {
            0x0 => false,
            0x1 => true,
            _ => return Err(Error::Protocol(format!("PROXY command {command} is not one this end knows"))),
        };

        // §2.2: a receiver of LOCAL must accept the connection and discard the
        // rest of the block, "including the family which is ignored".
        if !relayed {
            return Ok(Some((Self { version: 2, relayed, source: None, destination: None, tlvs: Vec::new() }, total)));
        }

        let family = input[13] >> 4;
        let transport = input[13] & 0x0f;
        if transport > 2 {
            return Err(Error::Protocol(format!("PROXY transport {transport} is not one this end knows")));
        }

        let block = &input[16..total];
        let (addresses, rest) = match family {
            0x0 => (0, block),
            0x1 => (12, block),
            0x2 => (36, block),
            0x3 => (216, block),
            _ => return Err(Error::Protocol(format!("PROXY address family {family} is not one this end knows"))),
        };

        if rest.len() < addresses {
            return Err(Error::Protocol("a PROXY header is too short for its addresses".into()));
        }

        let (source, destination) = match (family, transport) {
            // UNSPEC, or a Unix socket: no address to report (§2.2).
            (0x0 | 0x3, _) | (_, 0x0) => (None, None),
            (0x1, _) => {
                let source = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
                let destination = Ipv4Addr::new(block[4], block[5], block[6], block[7]);
                let ports = (u16::from_be_bytes([block[8], block[9]]), u16::from_be_bytes([block[10], block[11]]));
                (Some(SocketAddr::new(IpAddr::V4(source), ports.0)), Some(SocketAddr::new(IpAddr::V4(destination), ports.1)))
            }
            _ => {
                let mut source = [0u8; 16];
                let mut destination = [0u8; 16];
                source.copy_from_slice(&block[..16]);
                destination.copy_from_slice(&block[16..32]);
                let ports = (u16::from_be_bytes([block[32], block[33]]), u16::from_be_bytes([block[34], block[35]]));
                (Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(source)), ports.0)), Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(destination)), ports.1)))
            }
        };

        let mut tlvs = Vec::new();
        let mut cursor = &block[addresses..];
        let mut checksum = None;
        let mut offset = 16 + addresses;

        while !cursor.is_empty() {
            if cursor.len() < 3 {
                return Err(Error::Protocol("a PROXY TLV is cut short".into()));
            }
            let kind = cursor[0];
            let length = usize::from(u16::from_be_bytes([cursor[1], cursor[2]]));
            let value = cursor.get(3..3 + length).ok_or_else(|| Error::Protocol("a PROXY TLV overruns its header".into()))?;

            if kind == Self::PP2_TYPE_CRC32C {
                if length != 4 || checksum.is_some() {
                    return Err(Error::Protocol("a PROXY CRC-32C record is malformed".into()));
                }
                checksum = Some((offset + 3, u32::from_be_bytes([value[0], value[1], value[2], value[3]])));
            }

            tlvs.push((kind, Bytes::copy_from_slice(value)));
            cursor = &cursor[3 + length..];
            offset += 3 + length;
        }

        // §2.2.5: a receiver that can check the checksum must, over the
        // whole header with the checksum's own octets taken as zero.
        if let Some((at, expected)) = checksum {
            let mut copy = input[..total].to_vec();
            copy[at..at + 4].fill(0);
            if CRC32C::of(&copy) != expected {
                return Err(Error::Protocol("a PROXY header fails its CRC-32C".into()));
            }
        }

        let header = Self { version: 2, relayed, source, destination, tlvs };
        Ok(Some((header, total)))
    }

    /// The header as version 1 writes it.
    ///
    /// `UNKNOWN` when it relays nothing or its two addresses are not of one
    /// family.
    pub fn encode_v1(&self) -> Vec<u8> {
        match (self.relayed, self.source, self.destination) {
            (true, Some(SocketAddr::V4(source)), Some(SocketAddr::V4(destination))) => {
                format!("PROXY TCP4 {} {} {} {}\r\n", source.ip(), destination.ip(), source.port(), destination.port()).into_bytes()
            }
            (true, Some(SocketAddr::V6(source)), Some(SocketAddr::V6(destination))) => {
                format!("PROXY TCP6 {} {} {} {}\r\n", source.ip(), destination.ip(), source.port(), destination.port()).into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        }
    }

    /// The header as version 2 writes it, with its TLVs, over a stream
    /// transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the TLVs do not fit the header's
    /// two-octet length.
    pub fn encode_v2(&self) -> Result<Vec<u8>, Error> {
        let mut out = Self::SIGNATURE.to_vec();
        out.push(0x20 | u8::from(self.relayed));

        let mut block = Vec::new();
        match (self.relayed, self.source, self.destination) {
            (true, Some(SocketAddr::V4(source)), Some(SocketAddr::V4(destination))) => {
                out.push(0x11);
                block.extend_from_slice(&source.ip().octets());
                block.extend_from_slice(&destination.ip().octets());
                block.extend_from_slice(&source.port().to_be_bytes());
                block.extend_from_slice(&destination.port().to_be_bytes());
            }
            (true, Some(SocketAddr::V6(source)), Some(SocketAddr::V6(destination))) => {
                out.push(0x21);
                block.extend_from_slice(&source.ip().octets());
                block.extend_from_slice(&destination.ip().octets());
                block.extend_from_slice(&source.port().to_be_bytes());
                block.extend_from_slice(&destination.port().to_be_bytes());
            }
            _ => out.push(0x00),
        }

        for (kind, value) in &self.tlvs {
            let length = u16::try_from(value.len()).map_err(|_| Error::Invalid("a PROXY TLV is longer than 65535 octets".into()))?;
            block.push(*kind);
            block.extend_from_slice(&length.to_be_bytes());
            block.extend_from_slice(value);
        }

        let length = u16::try_from(block.len()).map_err(|_| Error::Invalid("a PROXY header is longer than 65535 octets".into()))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&block);
        Ok(out)
    }
}

/// CRC-32C (Castagnoli), as version 2's checksum record carries it.
pub struct CRC32C;

impl CRC32C {
    /// The reflected polynomial.
    pub const POLYNOMIAL: u32 = 0x82f6_3b78;

    /// The checksum of `data`.
    ///
    /// Bit by bit: it runs once per connection over a header of a few dozen
    /// octets, where a table would cost more memory than it saves time.
    pub fn of(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for octet in data {
            crc ^= u32::from(*octet);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { (crc >> 1) ^ Self::POLYNOMIAL } else { crc >> 1 };
            }
        }
        !crc
    }
}

/// Whether, and from whom, a server's stream ports take a PROXY header.
///
/// Set on [`ServerConfig::proxy_protocol`]: every connection to every TCP
/// and Unix socket port of the server must then begin with one. QUIC ports
/// are not affected; the PROXY protocol is defined over streams.
///
/// [`ServerConfig::proxy_protocol`]: crate::api::server::ServerConfig::proxy_protocol
#[derive(Debug, Clone, PartialEq)]
pub struct ProxyProtocol {
    /// The load balancers a header is taken from. `None` takes one from any
    /// peer, which is only safe on a port nothing else can reach; with a
    /// list, a connection from anywhere else is closed before anything is
    /// read.
    pub sources: Option<TrustedProxies>,
    /// In seconds, how long a connection has to deliver its header; zero has
    /// no bound but [`Limits::handshake_timeout`], which covers it too.
    /// [`ProxyProtocol::TIMEOUT`] by default.
    ///
    /// [`Limits::handshake_timeout`]: crate::types::Limits::handshake_timeout
    pub timeout: f64,
    /// The longest version 2 header taken, TLVs included.
    /// [`ProxyProtocol::MAX_SIZE`] by default.
    pub max_size: usize,
    /// Whether version 1, the text form, is accepted. On by default.
    pub v1: bool,
    /// Whether version 2, the binary form, is accepted. On by default.
    pub v2: bool,
}

impl Default for ProxyProtocol {
    fn default() -> Self {
        Self { sources: None, timeout: Self::TIMEOUT, max_size: Self::MAX_SIZE, v1: true, v2: true }
    }
}

impl ProxyProtocol {
    /// The default for [`ProxyProtocol::timeout`]: 5 s, a load balancer
    /// writes the header with its first octets, so anything slower is not
    /// one.
    pub const TIMEOUT: f64 = 5.0;
    /// The default for [`ProxyProtocol::max_size`]: room for the TLVs load
    /// balancers commonly add (TLS details, a VPC or link identifier), and
    /// small enough to read in one go.
    pub const MAX_SIZE: usize = 4096;

    /// Reads the header off the start of a connection from `peer`, and
    /// returns the transport positioned just past it and the client the
    /// header names — `peer` itself for a header that relays nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the peer is not one of
    /// [`ProxyProtocol::sources`], when the header is of a version turned
    /// off or does not parse, [`Error::Limit`] when it is too long,
    /// [`Error::Timeout`] past [`ProxyProtocol::timeout`], and
    /// [`Error::Closed`] or [`Error::IO`] when the connection ends first.
    pub async fn read(&self, transport: Box<dyn Transport>, peer: Option<SocketAddr>) -> Result<(Box<dyn Transport>, Option<SocketAddr>, ProxyHeader), Error> {
        if let Some(sources) = &self.sources
            && !sources.trusts(peer.map(|peer| peer.ip()))
        {
            return Err(Error::Protocol("a PROXY header was expected from a peer that is not a configured source".into()));
        }

        let reading = std::pin::pin!(self.read_header(transport));
        let (transport, header) = sync::Timeout::within(self.timeout, reading).await??;

        let client = match (header.relayed, header.source) {
            (true, Some(source)) => Some(source),
            _ => peer,
        };

        Ok((transport, client, header))
    }

    /// `incoming` past its header, with the client and the connection ID the
    /// header gives it.
    ///
    /// A connection that is not a stream has no header to read, and comes
    /// back as it is.
    ///
    /// # Errors
    ///
    /// As [`ProxyProtocol::read`].
    pub async fn relayed(&self, incoming: Incoming) -> Result<Incoming, Error> {
        match incoming {
            Incoming::Stream { transport, id, client } => {
                let (transport, relayed, _) = self.read(transport, client).await?;
                let id = match relayed {
                    Some(address) if relayed != client => ConnectionID(Bytes::from(address.to_string())),
                    _ => id,
                };
                Ok(Incoming::Stream { transport, id, client: relayed })
            }
            #[cfg(feature = "http3")]
            incoming @ Incoming::QUIC(_) => Ok(incoming),
        }
    }

    async fn read_header(&self, transport: Box<dyn Transport>) -> Result<(Box<dyn Transport>, ProxyHeader), Error> {
        let mut transport = transport;
        let mut buffer = BytesMut::with_capacity(256);
        let max = self.max_size.max(16);

        loop {
            match ProxyHeader::parse(&buffer, max)? {
                Some((header, used)) => {
                    if (header.version == 1 && !self.v1) || (header.version == 2 && !self.v2) {
                        return Err(Error::Protocol(format!("PROXY protocol version {} is turned off", header.version)));
                    }

                    buffer.advance(used);
                    let transport: Box<dyn Transport> = match buffer.is_empty() {
                        true => transport,
                        false => Box::new(Rewind::new(buffer.freeze(), transport)),
                    };
                    return Ok((transport, header));
                }
                None => {
                    // Read no further than the header can need, so little
                    // of what follows it has to be put back.
                    let wanted = match buffer.len() >= 16 && buffer[..12] == ProxyHeader::SIGNATURE {
                        true => 16 + usize::from(u16::from_be_bytes([buffer[14], buffer[15]])) - buffer.len(),
                        false if buffer.len() < 16 => 16 - buffer.len(),
                        false => ProxyHeader::V1_MAX - buffer.len(),
                    };
                    buffer.reserve(wanted);
                    let mut chunk = buffer.split_off(buffer.len());
                    chunk.resize(wanted, 0);
                    let read = transport.read(&mut chunk).await?;
                    if read == 0 {
                        return Err(Error::Closed);
                    }
                    chunk.truncate(read);
                    buffer.unsplit(chunk);
                }
            }
        }
    }
}

/// A transport that hands out octets already read from it before reading
/// any more.
///
/// What puts back what was read past a header, so whatever reads the
/// transport next — a TLS handshake, an HTTP/1 request line — starts where
/// the header ended. Writes go straight through.
pub struct Rewind<T> {
    prefix: Bytes,
    inner: T,
}

impl<T> Rewind<T> {
    /// A transport that reads `prefix` first, then `inner`.
    pub fn new(prefix: Bytes, inner: T) -> Self {
        Self { prefix, inner }
    }

    /// The transport underneath, and whatever of the prefix is unread.
    pub fn into_parts(self) -> (Bytes, T) {
        (self.prefix, self.inner)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Rewind<T> {
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..length]);
            self.prefix.advance(length);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Rewind<T> {
    fn poll_write(mut self: Pin<&mut Self>, context: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, context: &mut Context<'_>, buffers: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
