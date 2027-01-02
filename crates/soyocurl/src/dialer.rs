//! Getting a connection to an origin the way curl's options ask: name
//! overrides (`--resolve`, `--connect-to`), DNS over HTTPS, address family,
//! socket options, local address and port, Unix sockets, proxies (HTTP,
//! HTTPS, SOCKS4, SOCKS4a, SOCKS5), the PROXY protocol header, TLS, and
//! HTTP/3.

use crate::failure::{Failure, Stage};
use crate::operation::{HTTPChoice, Operation, ProxyKind};
use crate::trace::Trace;
use soyokaze::api::client::Client;
use soyokaze::proxy::{Proxy, ProxyCredentials, ProxyScheme, ProxyTunnel};
use soyokaze::versions::connection::Transport;
use soyokaze::{AnyConnection, Connection, Port, Version};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One `--resolve` entry: `[+]HOST:PORT:ADDRESS[,ADDRESS]...`, or
/// `-HOST:PORT` to drop an earlier one. `*` matches any host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveEntry {
    /// The host, lower case, or `*`.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The addresses.
    pub addresses: Vec<IpAddr>,
}

impl ResolveEntry {
    /// Reads every `--resolve` argument in order, applying removals.
    pub fn parse_all(arguments: &[String]) -> Vec<ResolveEntry> {
        let mut entries: Vec<ResolveEntry> = Vec::new();
        for argument in arguments {
            if let Some(rest) = argument.strip_prefix('-') {
                if let Some((host, port)) = rest.rsplit_once(':')
                    && let Ok(port) = port.parse::<u16>()
                {
                    let host = host.to_ascii_lowercase();
                    entries.retain(|entry| !(entry.host == host && entry.port == port));
                }
                continue;
            }
            let text = argument.strip_prefix('+').unwrap_or(argument);
            let Some((host, rest)) = ResolveEntry::host_part(text) else {
                crate::report::Report::warn(&format!("Couldn't parse CURLOPT_RESOLVE entry '{}'", argument));
                continue;
            };
            let Some((port, addresses)) = rest.split_once(':') else {
                crate::report::Report::warn(&format!("Couldn't parse CURLOPT_RESOLVE entry '{}'", argument));
                continue;
            };
            let Ok(port) = port.parse::<u16>() else {
                crate::report::Report::warn(&format!("Couldn't parse CURLOPT_RESOLVE entry '{}'", argument));
                continue;
            };
            let addresses: Vec<IpAddr> =
                addresses.split(',').filter_map(|address| address.trim().trim_start_matches('[').trim_end_matches(']').parse().ok()).collect();
            if addresses.is_empty() {
                crate::report::Report::warn(&format!("Couldn't parse CURLOPT_RESOLVE entry '{}'", argument));
                continue;
            }
            entries.push(ResolveEntry { host: host.to_ascii_lowercase(), port, addresses });
        }
        entries
    }

    /// Splits off a host, which may be an IPv6 literal in brackets, and the
    /// rest after its colon.
    fn host_part(text: &str) -> Option<(&str, &str)> {
        if let Some(rest) = text.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            return Some((host, after.strip_prefix(':')?));
        }
        text.split_once(':')
    }
}

/// One `--connect-to` entry: `HOST1:PORT1:HOST2:PORT2`, any part of which
/// may be empty (matches anything, or keeps the original).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectTo {
    /// The host to match, or empty for any.
    pub from_host: String,
    /// The port to match, or `None` for any.
    pub from_port: Option<u16>,
    /// The host to connect to instead, or empty to keep it.
    pub to_host: String,
    /// The port to connect to instead as it was written, or empty to keep
    /// it. Read only when the entry applies, as curl does.
    pub to_port: String,
}

impl ConnectTo {
    /// Reads one `--connect-to` argument; the last colon may be left out.
    /// `None` for one that can match no connection.
    pub fn parse(text: &str) -> Option<ConnectTo> {
        let mut parts: Vec<String> = Vec::with_capacity(4);
        let mut rest = text;
        for index in 0..3 {
            let (part, after) = match rest.strip_prefix('[') {
                Some(inner) => inner.split_once(']')?,
                None => rest.split_at(rest.find(':').unwrap_or(rest.len())),
            };
            parts.push(part.to_string());
            rest = match after.strip_prefix(':') {
                Some(after) => after,
                None if index == 2 && after.is_empty() => "",
                None => return None,
            };
        }
        let port = |text: &str| -> Option<Option<u16>> { if text.is_empty() { Some(None) } else { text.parse().ok().map(Some) } };
        Some(ConnectTo { from_host: parts[0].to_ascii_lowercase(), from_port: port(&parts[1])?, to_host: parts[2].clone(), to_port: rest.to_string() })
    }

    /// Where `host:port` is to be connected, after the first entry that
    /// matches.
    ///
    /// # Errors
    ///
    /// [`Failure::SETOPT_OPTION_SYNTAX`] when that entry's port is none:
    /// going to the original host instead would reach the very server the
    /// option is there to avoid.
    pub fn apply(entries: &[ConnectTo], host: &str, port: u16) -> Result<(String, u16), Failure> {
        for entry in entries {
            let host_matches = entry.from_host.is_empty() || entry.from_host.eq_ignore_ascii_case(host);
            let port_matches = entry.from_port.is_none_or(|from| from == port);
            if host_matches && port_matches {
                let to_host = if entry.to_host.is_empty() { host.to_string() } else { entry.to_host.clone() };
                let to_port = match entry.to_port.as_str() {
                    "" => port,
                    digits => digits
                        .parse()
                        .map_err(|_| Failure::new(Failure::SETOPT_OPTION_SYNTAX, format!("No valid port number in '{}:{}'", entry.to_host, digits)))?,
                };
                return Ok((to_host, to_port));
            }
        }
        Ok((host.to_string(), port))
    }
}

/// The proxy an operation goes through, as curl chooses it: `-x` and the
/// SOCKS options, else the environment (`http_proxy`, `HTTPS_PROXY`,
/// `ALL_PROXY` and their other cases), unless `--noproxy` or `NO_PROXY`
/// exempts the host.
#[derive(Clone, Debug)]
pub struct ProxyChoice {
    /// How to talk to it.
    pub kind: ProxyKind,
    /// `https` for an HTTPS proxy.
    pub secure: bool,
    /// Its host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// What to log in with.
    pub user: Option<(String, String)>,
}

impl ProxyChoice {
    /// The proxy for a URL with `scheme` and `host`, if any.
    ///
    /// # Errors
    ///
    /// A malformed proxy, as [`Failure::COULDNT_RESOLVE_PROXY`] or
    /// [`Failure::URL_MALFORMAT`].
    pub fn choose(operation: &Operation, scheme: &str, host: &str, port: u16) -> Result<Option<ProxyChoice>, Failure> {
        let environment = |names: &[&str]| names.iter().find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()));
        let noproxy = operation.noproxy.clone().or_else(|| environment(&["NO_PROXY", "no_proxy"]));
        if let Some(list) = &noproxy
            && (list.trim() == "*" || soyokaze::proxy::NoProxy::parse(list).matches(host, port))
        {
            return Ok(None);
        }
        let (text, mut kind) = match &operation.proxy {
            Some(text) if text.is_empty() => return Ok(None),
            Some(text) => (text.clone(), operation.proxy_kind),
            None => {
                let specific = match scheme {
                    "http" | "ws" => environment(&["http_proxy"]),
                    "https" | "wss" => environment(&["https_proxy", "HTTPS_PROXY"]),
                    _ => None,
                };
                match specific.or_else(|| environment(&["all_proxy", "ALL_PROXY"])) {
                    Some(text) => (text, ProxyKind::HTTP),
                    None => return Ok(None),
                }
            }
        };
        let (scheme_part, rest) = match text.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, text.as_str()),
        };
        let mut secure = false;
        if let Some(scheme) = &scheme_part {
            kind = match scheme.as_str() {
                "http" => ProxyKind::HTTP,
                "https" => {
                    secure = true;
                    ProxyKind::HTTP
                }
                "socks4" => ProxyKind::SOCKS4,
                "socks4a" => ProxyKind::SOCKS4A,
                "socks5" => ProxyKind::SOCKS5,
                "socks5h" => ProxyKind::SOCKS5Hostname,
                other => return Err(Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Unsupported proxy scheme for '{}'", other))),
            };
        }
        let rest = rest.split('/').next().unwrap_or(rest);
        let (userinfo, hostport) = match rest.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, rest),
        };
        let (proxy_host, proxy_port) = if let Some(inner) = hostport.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(|| Failure::new(Failure::COULDNT_RESOLVE_PROXY, "Unsupported proxy syntax"))?;
            (host.to_string(), after.strip_prefix(':').map(str::to_string))
        } else {
            match hostport.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), Some(port.to_string())),
                None => (hostport.to_string(), None),
            }
        };
        if proxy_host.is_empty() {
            return Err(Failure::new(Failure::COULDNT_RESOLVE_PROXY, "Couldn't resolve proxy name"));
        }
        let default_port = match kind {
            ProxyKind::HTTP | ProxyKind::HTTP1_0 if secure => 443,
            ProxyKind::HTTP | ProxyKind::HTTP1_0 => 1080,
            _ => 1080,
        };
        let proxy_port = match proxy_port {
            Some(port) => port.parse::<u16>().map_err(|_| Failure::new(Failure::URL_MALFORMAT, "Unsupported proxy port"))?,
            None => default_port,
        };
        let http = matches!(kind, ProxyKind::HTTP | ProxyKind::HTTP1_0);
        let user = match (&operation.proxy_user, userinfo) {
            _ if http && !operation.proxy_basic => None,
            (Some(user), _) => Some(match user.split_once(':') {
                Some((name, password)) => (name.to_string(), password.to_string()),
                None => (user.clone(), String::new()),
            }),
            (None, Some(userinfo)) => {
                let decode = |text: &str| String::from_utf8_lossy(&soyokaze::codecs::percent::Percent::decode(text.as_bytes())).into_owned();
                Some(match userinfo.split_once(':') {
                    Some((name, password)) => (decode(name), decode(password)),
                    None => (decode(userinfo), String::new()),
                })
            }
            (None, None) => None,
        };
        Ok(Some(ProxyChoice { kind, secure, host: proxy_host, port: proxy_port, user }))
    }

    /// Whether requests go to it in absolute form, without a tunnel.
    pub fn forwards(&self, scheme: &str, tunnel: bool) -> bool {
        matches!(self.kind, ProxyKind::HTTP | ProxyKind::HTTP1_0) && !tunnel && (scheme == "http" || scheme == "ws")
    }

    /// `Proxy-Authorization: Basic ...` for it, if it has a user.
    pub fn authorization(&self) -> Option<String> {
        let (user, password) = self.user.as_ref()?;
        soyokaze::auth::Credentials::new(user.clone(), password.clone()).basic().ok()
    }
}

/// A connection made, and what was learnt making it.
pub struct Connected {
    /// The connection.
    pub connection: AnyConnection,
    /// The address connected to.
    pub remote: Option<SocketAddr>,
    /// The local address.
    pub local: Option<SocketAddr>,
    /// Seconds from the start to the name resolved.
    pub namelookup: f64,
    /// Seconds from the start to the transport connected.
    pub connect: f64,
    /// Seconds from the start to TLS done (0 without TLS).
    pub appconnect: f64,
    /// Whether a proxy was used.
    pub proxy_used: bool,
    /// Whether requests go to a proxy in absolute form.
    pub forwarding: Option<ProxyChoice>,
    /// The status of the proxy's answer to `CONNECT`, if one was sent.
    pub connect_code: u16,
}

/// Dials for one operation.
pub struct Dialer<'a> {
    /// The client the TLS set-up and connections come from.
    pub client: &'a Client,
    /// The options.
    pub operation: &'a Operation,
    /// `--resolve`.
    pub resolve: Vec<ResolveEntry>,
    /// `--connect-to`.
    pub connect_to: Vec<ConnectTo>,
    /// Where messages go.
    pub trace: &'a Trace,
    /// The transfer number, for `--trace-ids`.
    pub transfer: u64,
}

impl<'a> Dialer<'a> {
    /// A dialer for `operation`.
    pub fn new(client: &'a Client, operation: &'a Operation, trace: &'a Trace, transfer: u64) -> Self {
        Dialer {
            client,
            operation,
            resolve: ResolveEntry::parse_all(&operation.resolve),
            connect_to: operation.connect_to.iter().filter_map(|text| ConnectTo::parse(text)).collect(),
            trace,
            transfer,
        }
    }

    /// The versions to offer for `scheme`, as the options ask.
    pub fn versions(choice: HTTPChoice, secure: bool, no_alpn: bool) -> Vec<Version> {
        match choice {
            HTTPChoice::V1_0 => vec![Version::V1_0],
            HTTPChoice::V1_1 => vec![Version::V1_1],
            HTTPChoice::V2PriorKnowledge => vec![Version::V2_0],
            HTTPChoice::V3Only => vec![Version::V3_0],
            _ if !secure || no_alpn => vec![Version::V1_1],
            HTTPChoice::V3 => vec![Version::V3_0, Version::V2_0, Version::V1_1],
            HTTPChoice::Default | HTTPChoice::V2 => vec![Version::V2_0, Version::V1_1],
        }
    }

    /// The addresses `host` resolves to, honouring `--resolve`, DNS over
    /// HTTPS and `-4`/`-6`.
    ///
    /// # Errors
    ///
    /// [`Failure::COULDNT_RESOLVE_HOST`] when nothing is left.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Failure> {
        let lower = host.to_ascii_lowercase();
        // A later entry replaces an earlier one, and `*` is for the hosts no
        // entry names.
        let named = |name: &str| self.resolve.iter().rev().find(|entry| entry.port == port && entry.host == name);
        let entry = named(&lower).or_else(|| named("*"));
        let mut addresses: Vec<SocketAddr> = match entry {
            Some(entry) => {
                self.trace.info(&format!("Resolve address '{}' found illegal", host).replace(" found illegal", " from --resolve"), self.transfer, None);
                entry.addresses.iter().map(|address| SocketAddr::new(*address, port)).collect()
            }
            None => {
                if let Ok(address) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                    vec![SocketAddr::new(address, port)]
                } else if let Some(doh) = &self.operation.doh_url {
                    crate::doh::DoH::resolve(doh, host, port, self.operation)
                        .await
                        .map_err(|failure| Failure::new(Failure::COULDNT_RESOLVE_HOST, format!("Could not resolve host: {} ({})", host, failure.message)))?
                } else {
                    self.client
                        .resolve(host, port)
                        .await
                        .map_err(|_| Failure::new(Failure::COULDNT_RESOLVE_HOST, format!("Could not resolve host: {}", host)))?
                }
            }
        };
        match self.operation.ip_version {
            Some(4) => addresses.retain(SocketAddr::is_ipv4),
            Some(6) => addresses.retain(SocketAddr::is_ipv6),
            _ => {}
        }
        if addresses.is_empty() {
            return Err(Failure::new(Failure::COULDNT_RESOLVE_HOST, format!("Could not resolve host: {}", host)));
        }
        Ok(addresses)
    }

    /// Opens a TCP connection to one of `addresses`, racing them the Happy
    /// Eyeballs way (the next starts after `--happy-eyeballs-timeout-ms`,
    /// 200 ms by default, or when the one before fails).
    ///
    /// # Errors
    ///
    /// [`Failure::COULDNT_CONNECT`] (or [`Failure::INTERFACE_FAILED`]) with
    /// the last failure.
    pub async fn tcp(&self, host: &str, addresses: &[SocketAddr], started: Instant) -> Result<tokio::net::TcpStream, Failure> {
        let ordered = Client::interleave(addresses);
        let delay = Duration::from_millis(self.operation.happy_eyeballs_timeout.unwrap_or(200));
        let mut attempts = tokio::task::JoinSet::new();
        let mut index = 0;
        let mut last: Option<Failure> = None;
        loop {
            if index < ordered.len() {
                let address = ordered[index];
                self.trace.info(&format!("  Trying {}...", Dialer::display(address)), self.transfer, None);
                let socket = self.socket(address).inspect_err(|failure| last = Some(failure.clone()));
                if let Ok(socket) = socket {
                    attempts.spawn(async move { (address, socket.connect(address).await) });
                }
                index += 1;
            }
            if attempts.is_empty() {
                if index >= ordered.len() {
                    break;
                }
                continue;
            }
            let next = if index < ordered.len() {
                match tokio::time::timeout(delay, attempts.join_next()).await {
                    Ok(result) => result,
                    Err(_) => continue,
                }
            } else {
                attempts.join_next().await
            };
            match next {
                Some(Ok((_, Ok(stream)))) => {
                    attempts.abort_all();
                    return Ok(stream);
                }
                Some(Ok((address, Err(error)))) => {
                    let elapsed = started.elapsed().as_millis();
                    self.trace.info(&format!("connect to {} port {} failed: {}", address.ip(), address.port(), error), self.transfer, None);
                    last = Some(Failure::new(
                        Failure::COULDNT_CONNECT,
                        format!("Failed to connect to {} port {} after {} ms: {}", host, address.port(), elapsed, Dialer::reason(&error)),
                    ));
                }
                Some(Err(_)) | None => {}
            }
        }
        Err(last.unwrap_or_else(|| Failure::new(Failure::COULDNT_CONNECT, format!("Failed to connect to {}", host))))
    }

    /// How curl words a connect failure.
    fn reason(error: &std::io::Error) -> String {
        match error.kind() {
            std::io::ErrorKind::ConnectionRefused => "Could not connect to server".to_string(),
            std::io::ErrorKind::TimedOut => "Connection timed out".to_string(),
            _ => error.to_string(),
        }
    }

    /// An address as curl prints it, IPv6 in brackets.
    pub fn display(address: SocketAddr) -> String {
        match address {
            SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
        }
    }

    /// A socket with the options set (`--tcp-nodelay`, `--keepalive-*`,
    /// `--ip-tos`, `--interface`, `--local-port`, `--tcp-fastopen`).
    ///
    /// # Errors
    ///
    /// [`Failure::INTERFACE_FAILED`] when the local address or device
    /// cannot be bound, [`Failure::COULDNT_CONNECT`] when the socket cannot
    /// be made.
    pub fn socket(&self, address: SocketAddr) -> Result<tokio::net::TcpSocket, Failure> {
        let fail = |error: std::io::Error| Failure::new(Failure::COULDNT_CONNECT, error.to_string());
        let domain = if address.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
        let protocol = if self.operation.mptcp { Dialer::mptcp() } else { Some(socket2::Protocol::TCP) };
        let socket = socket2::Socket::new(domain, socket2::Type::STREAM, protocol)
            .or_else(|_| socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)))
            .map_err(fail)?;
        socket.set_nonblocking(true).map_err(fail)?;
        socket.set_tcp_nodelay(self.operation.tcp_nodelay).map_err(fail)?;
        if self.operation.keepalive {
            let idle = Duration::from_secs(self.operation.keepalive_time.unwrap_or(60));
            let mut keepalive = socket2::TcpKeepalive::new().with_time(idle).with_interval(idle);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(count) = self.operation.keepalive_count {
                keepalive = keepalive.with_retries(count.min(u64::from(u32::MAX)) as u32);
            }
            socket.set_tcp_keepalive(&keepalive).map_err(fail)?;
        }
        if let Some(tos) = self.operation.ip_tos {
            if address.is_ipv4() {
                let _ = socket.set_tos_v4(u32::from(tos));
            } else {
                let _ = socket.set_tclass_v6(u32::from(tos));
            }
        }
        if let Some(interface) = &self.operation.interface {
            self.bind_interface(&socket, interface, address)?;
        }
        if let Some((low, high)) = self.operation.local_port {
            let ip: IpAddr = match socket.local_addr().ok().and_then(|local| local.as_socket()) {
                Some(local) if !local.ip().is_unspecified() => local.ip(),
                _ => {
                    if address.is_ipv4() {
                        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                    }
                }
            };
            let bound = (low..=high).any(|port| socket.bind(&SocketAddr::new(ip, port).into()).is_ok());
            if !bound {
                return Err(Failure::new(Failure::INTERFACE_FAILED, format!("bind failed with errno: no free local port in {}-{}", low, high)));
            }
        }
        let stream: std::net::TcpStream = socket.into();
        Ok(tokio::net::TcpSocket::from_std_stream(stream))
    }

    /// The MPTCP protocol number where the platform has one.
    fn mptcp() -> Option<socket2::Protocol> {
        #[cfg(target_os = "linux")]
        {
            Some(socket2::Protocol::from(262))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Some(socket2::Protocol::TCP)
        }
    }

    /// Binds to `--interface`: `if!NAME` a device, `host!NAME` an address,
    /// `ifhost!DEVICE!HOST` both, or a bare name that is tried as an address
    /// and then as a device.
    fn bind_interface(&self, socket: &socket2::Socket, interface: &str, address: SocketAddr) -> Result<(), Failure> {
        let fail = |what: &str| Failure::new(Failure::INTERFACE_FAILED, format!("Failed binding local connection end: {}", what));
        let (device, host) = if let Some(device) = interface.strip_prefix("if!") {
            (Some(device), None)
        } else if let Some(host) = interface.strip_prefix("host!") {
            (None, Some(host))
        } else if let Some(rest) = interface.strip_prefix("ifhost!") {
            let (device, host) = rest.split_once('!').ok_or_else(|| fail(interface))?;
            (Some(device), Some(host))
        } else if interface.parse::<IpAddr>().is_ok() {
            (None, Some(interface))
        } else {
            (Some(interface), None)
        };
        if let Some(device) = device {
            Dialer::bind_device(socket, device, address).map_err(|error| fail(&format!("{}: {}", device, error)))?;
        }
        if let Some(host) = host {
            let ip: IpAddr = host.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| fail(host))?;
            socket.bind(&SocketAddr::new(ip, 0).into()).map_err(|error| fail(&error.to_string()))?;
        }
        Ok(())
    }

    /// Binds a socket to a network device.
    #[allow(unused_variables)]
    fn bind_device(socket: &socket2::Socket, device: &str, address: SocketAddr) -> std::io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            socket.bind_device(Some(device.as_bytes()))
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let name = std::ffi::CString::new(device).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad interface name"))?;
            // SAFETY: `name` is a valid NUL-terminated string for the call.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            let index = std::num::NonZeroU32::new(index).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such interface"))?;
            if address.is_ipv4() { socket.bind_device_by_index_v4(Some(index)) } else { socket.bind_device_by_index_v6(Some(index)) }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
        {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "binding to a device is not supported here"))
        }
    }

    /// Writes a PROXY protocol version 1 header (`--haproxy-protocol`).
    ///
    /// # Errors
    ///
    /// [`Failure::SEND_ERROR`] when it cannot be written.
    pub async fn haproxy(&self, stream: &mut tokio::net::TcpStream) -> Result<(), Failure> {
        let (Ok(local), Ok(remote)) = (stream.local_addr(), stream.peer_addr()) else {
            return Err(Failure::new(Failure::SEND_ERROR, "no addresses for the PROXY header"));
        };
        let source = match &self.operation.haproxy_client_ip {
            Some(text) => text.parse::<IpAddr>().map_err(|_| Failure::new(Failure::FAILED_INIT, format!("bad --haproxy-clientip '{}'", text)))?,
            None => local.ip(),
        };
        let family = if source.is_ipv4() && remote.is_ipv4() { "TCP4" } else { "TCP6" };
        let line = format!("PROXY {} {} {} {} {}\r\n", family, source, remote.ip(), local.port(), remote.port());
        stream.write_all(line.as_bytes()).await.map_err(|error| Failure::new(Failure::SEND_ERROR, error.to_string()))
    }

    /// Opens a connection to `scheme://host:port`. With an `alternative`
    /// (RFC 7838 §2), HTTP/3 is tried at its host and port; the certificate
    /// is still checked for `host` (§2.1).
    ///
    /// # Errors
    ///
    /// The failure, with curl's code.
    pub async fn open(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        alternative: Option<&crate::caches::AltEntry>,
        started: Instant,
    ) -> Result<Connected, Failure> {
        let secure = matches!(scheme, "https" | "wss");
        let versions = Dialer::versions(self.operation.http, secure, self.operation.no_alpn);
        let authority = soyokaze::URL::authority_of(if secure { "https" } else { "http" }, host, port);
        let id = self.client.id(host, &Port::TCP(port));

        if let Some(path) = &self.operation.unix_socket {
            let transport = Dialer::unix(path, self.operation.abstract_unix_socket).await?;
            let connect = started.elapsed().as_secs_f64();
            self.trace.info(&format!("Connected to {} ({}) port {}", host, path, port), self.transfer, None);
            let connection = self.finish(secure, host, transport, id, &authority, &versions).await?;
            let appconnect = if secure { started.elapsed().as_secs_f64() } else { 0.0 };
            return Ok(Connected {
                connection,
                remote: None,
                local: None,
                namelookup: 0.0,
                connect,
                appconnect,
                proxy_used: false,
                forwarding: None,
                connect_code: 0,
            });
        }

        let proxy = ProxyChoice::choose(self.operation, scheme, host, port)?;
        let (target_host, target_port) = ConnectTo::apply(&self.connect_to, host, port)?;

        if let Some(proxy) = proxy {
            return self.through_proxy(proxy, scheme, secure, host, &target_host, target_port, id, &authority, &versions, started).await;
        }

        if versions.first() == Some(&Version::V3_0) && secure {
            // --connect-to says where to go whatever the server offers.
            let (quic_host, quic_port) = match alternative {
                Some(entry) if (target_host.as_str(), target_port) == (host, port) => (entry.to_host.as_str(), entry.to_port),
                _ => (target_host.as_str(), target_port),
            };
            let quic_id = self.client.id(host, &Port::QUIC(quic_port));
            let attempt = match self.operation.tls_max {
                1..=3 => Err(Failure::new(Failure::SSL_CONNECT_ERROR, "QUIC needs at least TLS version 1.3")),
                _ => self.quic(host, quic_host, quic_port, quic_id, &authority, started).await,
            };
            match attempt {
                Ok((connection, remote, namelookup)) => {
                    let now = started.elapsed().as_secs_f64();
                    self.trace.info(&format!("Connected to {} ({}) port {} using HTTP/3", host, remote.ip(), remote.port()), self.transfer, None);
                    return Ok(Connected {
                        connection,
                        remote: Some(remote),
                        local: None,
                        namelookup,
                        connect: now,
                        appconnect: now,
                        proxy_used: false,
                        forwarding: None,
                        connect_code: 0,
                    });
                }
                Err(failure) if self.operation.http == HTTPChoice::V3Only => return Err(failure),
                Err(failure) => self.trace.info(&format!("QUIC failed ({}), falling back to TCP", failure.message), self.transfer, None),
            }
        }

        let addresses = self.resolve(&target_host, target_port).await?;
        let namelookup = started.elapsed().as_secs_f64();
        let mut stream = self.tcp(&target_host, &addresses, started).await?;
        let connect = started.elapsed().as_secs_f64();
        let remote = stream.peer_addr().ok();
        let local = stream.local_addr().ok();
        if let Some(remote) = remote {
            self.trace.info(&format!("Connected to {} ({}) port {}", host, remote.ip(), remote.port()), self.transfer, None);
        }
        if self.operation.haproxy_protocol {
            self.haproxy(&mut stream).await?;
        }
        let stream_versions: Vec<Version> = versions.iter().copied().filter(|version| *version != Version::V3_0).collect();
        let connection = self.finish(secure, host, Box::new(stream), id, &authority, &stream_versions).await?;
        let appconnect = if secure { started.elapsed().as_secs_f64() } else { 0.0 };
        Ok(Connected { connection, remote, local, namelookup, connect, appconnect, proxy_used: false, forwarding: None, connect_code: 0 })
    }

    /// Opens an HTTP/3 connection for `host` to `to_host:to_port`, and says
    /// which address answered and when the name was resolved.
    ///
    /// The addresses are raced here, one to each call of the library, which
    /// does not say which of several it connected to.
    ///
    /// # Errors
    ///
    /// As [`Dialer::resolve`], [`Failure::QUIC_CONNECT_ERROR`] when no address
    /// answers, and as [`crate::tls::TLSSetup::check_pin`].
    async fn quic(
        &self,
        host: &str,
        to_host: &str,
        to_port: u16,
        id: soyokaze::ConnectionID,
        authority: &str,
        started: Instant,
    ) -> Result<(AnyConnection, SocketAddr, f64), Failure> {
        let addresses = self.resolve(to_host, to_port).await?;
        let namelookup = started.elapsed().as_secs_f64();
        let attempt = |address: SocketAddr| {
            self.trace.info(&format!("  Trying {} with QUIC...", Dialer::display(address)), self.transfer, None);
            let id = id.clone();
            async move { self.client.connect_quic_to(host, &[address], id, authority).await.map(|connection| (connection, address)) }
        };
        let none = || soyokaze::Error::Invalid(format!("{} resolved to no address", to_host));
        let (connection, remote) = Client::race(&Client::interleave(&addresses), self.client.config.connection_attempt_delay, attempt, none)
            .await
            .map_err(|error| Failure::new(Failure::QUIC_CONNECT_ERROR, format!("QUIC connection error: {}", error)))?;
        let connection = crate::tls::TLSSetup::check_pin(self.operation, connection).await?;
        Ok((connection, remote, namelookup))
    }

    /// Runs TLS (for `secure`) and builds the connection over `transport`.
    ///
    /// # Errors
    ///
    /// TLS failures, as [`Failure::from_error`] maps them.
    pub async fn finish(
        &self,
        secure: bool,
        host: &str,
        transport: Box<dyn Transport>,
        id: soyokaze::ConnectionID,
        authority: &str,
        versions: &[Version],
    ) -> Result<AnyConnection, Failure> {
        if !secure {
            let version = *versions.first().unwrap_or(&Version::V1_1);
            return self.client.assemble(version, transport, id, authority).await.map_err(|error| Failure::from_error(&error, Stage::Connect));
        }
        let connection = self.client.connect_stream_tls(host, transport, id, authority).await.map_err(|error| Failure::from_error(&error, Stage::Connect))?;
        let security = connection.security();
        if let (Some(version), Some(cipher)) = (security.tls_version, security.tls_cipher) {
            self.trace.info(&format!("SSL connection using TLS version 0x{:04x} / cipher 0x{:04x}", version.0, cipher.0), self.transfer, None);
        }
        self.trace.info(&format!("using {}", Dialer::version_name(connection.version())), self.transfer, None);
        Ok(connection)
    }

    /// How curl names a version in verbose output.
    pub fn version_name(version: Version) -> &'static str {
        match version {
            Version::V1_0 => "HTTP/1.0",
            Version::V1_1 => "HTTP/1.x",
            Version::V2_0 => "HTTP/2",
            Version::V3_0 => "HTTP/3",
        }
    }

    /// Connects to a Unix socket (`--unix-socket`, `--abstract-unix-socket`).
    ///
    /// # Errors
    ///
    /// [`Failure::COULDNT_CONNECT`].
    pub async fn unix(path: &str, is_abstract: bool) -> Result<Box<dyn Transport>, Failure> {
        let fail = |error: std::io::Error| Failure::new(Failure::COULDNT_CONNECT, format!("Failed to connect to {}: {}", path, error));
        if is_abstract {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::linux::net::SocketAddrExt;
                let address = std::os::unix::net::SocketAddr::from_abstract_name(path.as_bytes()).map_err(fail)?;
                let stream = std::os::unix::net::UnixStream::connect_addr(&address).map_err(fail)?;
                stream.set_nonblocking(true).map_err(fail)?;
                return Ok(Box::new(tokio::net::UnixStream::from_std(stream).map_err(fail)?));
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            return Err(Failure::new(Failure::NOT_BUILT_IN, "abstract Unix sockets exist only on Linux"));
        }

        let stream = tokio::net::UnixStream::connect(path).await.map_err(fail)?;
        Ok(Box::new(stream))
    }

    /// Opens a connection through a proxy.
    #[allow(clippy::too_many_arguments)]
    async fn through_proxy(
        &self,
        proxy: ProxyChoice,
        scheme: &str,
        secure: bool,
        host: &str,
        target_host: &str,
        target_port: u16,
        id: soyokaze::ConnectionID,
        authority: &str,
        versions: &[Version],
        started: Instant,
    ) -> Result<Connected, Failure> {
        let proxy_addresses = self
            .resolve(&proxy.host, proxy.port)
            .await
            .map_err(|_| Failure::new(Failure::COULDNT_RESOLVE_PROXY, format!("Could not resolve proxy: {}", proxy.host)))?;
        let namelookup = started.elapsed().as_secs_f64();
        let stream = self.tcp(&proxy.host, &proxy_addresses, started).await?;
        let connect = started.elapsed().as_secs_f64();
        let remote = stream.peer_addr().ok();
        let local = stream.local_addr().ok();
        self.trace.info(
            &format!("Connected to {} ({}) port {}", proxy.host, remote.map(|address| address.ip().to_string()).unwrap_or_default(), proxy.port),
            self.transfer,
            None,
        );
        let mut transport: Box<dyn Transport> = Box::new(stream);
        if proxy.secure {
            transport = self.client.proxy_tls(&proxy.host, transport).await.map_err(|error| Failure::from_error(&error, Stage::Proxy))?;
        }
        let stream_versions: Vec<Version> = versions.iter().copied().filter(|version| *version != Version::V3_0).collect();
        if proxy.forwards(scheme, self.operation.proxy_tunnel) {
            let version = if proxy.kind == ProxyKind::HTTP1_0 { Version::V1_0 } else { Version::V1_1 };
            let proxy_authority = soyokaze::URL::authority_of("http", target_host, target_port);
            let connection = self.client.assemble(version, transport, id, &proxy_authority).await.map_err(|error| Failure::from_error(&error, Stage::Proxy))?;
            return Ok(Connected {
                connection,
                remote,
                local,
                namelookup,
                connect,
                appconnect: 0.0,
                proxy_used: true,
                forwarding: Some(proxy),
                connect_code: 0,
            });
        }
        let mut connect_code = 0;
        match proxy.kind {
            ProxyKind::HTTP | ProxyKind::HTTP1_0 => {
                connect_code = self.connect_tunnel(&mut transport, &proxy, target_host, target_port).await?;
            }
            ProxyKind::SOCKS4 | ProxyKind::SOCKS4A => {
                self.socks4(&mut transport, &proxy, target_host, target_port).await?;
            }
            ProxyKind::SOCKS5 | ProxyKind::SOCKS5Hostname => {
                let target = if proxy.kind == ProxyKind::SOCKS5 {
                    let addresses = self.resolve(target_host, target_port).await?;
                    addresses[0].ip().to_string()
                } else {
                    target_host.to_string()
                };
                let credentials = proxy.user.as_ref().map(|(user, password)| ProxyCredentials { username: user.clone(), password: password.clone() });
                let socks = Proxy {
                    scheme: if proxy.kind == ProxyKind::SOCKS5 { ProxyScheme::SOCKS5 } else { ProxyScheme::SOCKS5H },
                    host: proxy.host.clone(),
                    port: proxy.port,
                    credentials,
                };
                ProxyTunnel::default()
                    .open(&mut transport, &socks, &target, target_port)
                    .await
                    .map_err(|error| Failure::new(Failure::PROXY, format!("SOCKS5: {}", error)))?;
            }
        }
        self.trace.info("CONNECT tunnel established", self.transfer, None);
        let connection = self.finish(secure, host, transport, id, authority, &stream_versions).await?;
        let appconnect = if secure { started.elapsed().as_secs_f64() } else { 0.0 };
        Ok(Connected { connection, remote, local, namelookup, connect, appconnect, proxy_used: true, forwarding: None, connect_code })
    }

    /// Opens an HTTP `CONNECT` tunnel (RFC 9110 §9.3.6), with `--proxy-header`
    /// fields and `Proxy-Authorization`, and returns the proxy's status.
    ///
    /// # Errors
    ///
    /// [`Failure::RECV_ERROR`] for anything but a 2xx, as curl reports a
    /// refused tunnel.
    pub async fn connect_tunnel(&self, transport: &mut Box<dyn Transport>, proxy: &ProxyChoice, host: &str, port: u16) -> Result<u16, Failure> {
        let authority = if host.contains(':') { format!("[{}]:{}", host, port) } else { format!("{}:{}", host, port) };
        let version = if proxy.kind == ProxyKind::HTTP1_0 { "HTTP/1.0" } else { "HTTP/1.1" };
        let mut head = format!("CONNECT {} {}\r\nHost: {}\r\n", authority, version, authority);
        let mut sent_names: Vec<String> = Vec::new();
        for line in &self.operation.proxy_headers {
            if let Some((name, value)) = line.split_once(':') {
                sent_names.push(name.trim().to_ascii_lowercase());
                if !value.trim().is_empty() {
                    head.push_str(&format!("{}:{}\r\n", name.trim(), value));
                }
            }
        }
        if !sent_names.iter().any(|name| name == "proxy-authorization")
            && let Some(authorization) = proxy.authorization()
        {
            head.push_str(&format!("Proxy-Authorization: {}\r\n", authorization));
        }
        if !sent_names.iter().any(|name| name == "user-agent") {
            head.push_str(&format!("User-Agent: {}\r\n", crate::help::Help::user_agent()));
        }
        if !sent_names.iter().any(|name| name == "proxy-connection") {
            head.push_str("Proxy-Connection: Keep-Alive\r\n");
        }
        head.push_str("\r\n");
        if self.trace.active() {
            self.trace.event(crate::trace::TraceEvent::HeaderOut, head.as_bytes(), self.transfer, None);
        }
        transport.write_all(head.as_bytes()).await.map_err(|error| Failure::new(Failure::SEND_ERROR, error.to_string()))?;
        transport.flush().await.map_err(|error| Failure::new(Failure::SEND_ERROR, error.to_string()))?;
        loop {
            let reply = Dialer::read_head(transport, ProxyTunnel::MAX_HEAD).await?;
            if self.trace.active() {
                self.trace.event(crate::trace::TraceEvent::HeaderIn, &reply, self.transfer, None);
            }
            if !self.operation.suppress_connect_headers && self.operation.show_headers {
                let _ = std::io::Write::write_all(&mut std::io::stdout(), &reply);
            }
            let text = String::from_utf8_lossy(&reply);
            let status: u16 = text
                .split(' ')
                .nth(1)
                .and_then(|code| code.parse().ok())
                .ok_or_else(|| Failure::new(Failure::WEIRD_SERVER_REPLY, "Invalid CONNECT response"))?;
            if (100..200).contains(&status) {
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(Failure::new(Failure::RECV_ERROR, format!("CONNECT tunnel failed, response {}", status)));
            }
            return Ok(status);
        }
    }

    /// Reads one response head, octet by octet so nothing past it is taken.
    ///
    /// # Errors
    ///
    /// [`Failure::RECV_ERROR`] on a closed connection or a head over `max`.
    pub async fn read_head(transport: &mut Box<dyn Transport>, max: usize) -> Result<Vec<u8>, Failure> {
        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
            let count = transport.read(&mut byte).await.map_err(|error| Failure::new(Failure::RECV_ERROR, error.to_string()))?;
            if count == 0 {
                return Err(Failure::new(Failure::RECV_ERROR, "Proxy CONNECT aborted"));
            }
            head.push(byte[0]);
            if head.len() > max {
                return Err(Failure::new(Failure::RECV_ERROR, "Proxy CONNECT response too large"));
            }
        }
        Ok(head)
    }

    /// A SOCKS4 or SOCKS4a handshake.
    ///
    /// # Errors
    ///
    /// [`Failure::PROXY`] when the proxy refuses.
    pub async fn socks4(&self, transport: &mut Box<dyn Transport>, proxy: &ProxyChoice, host: &str, port: u16) -> Result<(), Failure> {
        let user = proxy.user.as_ref().map_or("", |(user, _)| user.as_str());
        let mut request = vec![4u8, 1];
        request.extend_from_slice(&port.to_be_bytes());
        if proxy.kind == ProxyKind::SOCKS4A {
            request.extend_from_slice(&[0, 0, 0, 1]);
            request.extend_from_slice(user.as_bytes());
            request.push(0);
            request.extend_from_slice(host.as_bytes());
            request.push(0);
        } else {
            let addresses = self.resolve(host, port).await?;
            let Some(SocketAddr::V4(address)) = addresses.into_iter().find(SocketAddr::is_ipv4) else {
                return Err(Failure::new(Failure::PROXY, "SOCKS4 connection to an IPv6 address is not possible"));
            };
            request.extend_from_slice(&address.ip().octets());
            request.extend_from_slice(user.as_bytes());
            request.push(0);
        }
        transport.write_all(&request).await.map_err(|error| Failure::new(Failure::PROXY, error.to_string()))?;
        let mut reply = [0u8; 8];
        transport.read_exact(&mut reply).await.map_err(|error| Failure::new(Failure::PROXY, error.to_string()))?;
        if reply[0] != 0 || reply[1] != 0x5a {
            return Err(Failure::new(Failure::PROXY, format!("SOCKS4 request rejected or failed (code {})", reply[1])));
        }
        Ok(())
    }
}
