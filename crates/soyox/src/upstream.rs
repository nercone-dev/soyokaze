//! Upstream groups: their servers, how one is picked, how each is known to
//! be up, and how connections to them are opened and kept.
//!
//! Connections to an upstream are opened as a proxy ([`Role::Proxy`]), not
//! as a user agent: a user agent adds `Accept-Encoding` and decodes what
//! comes back, and a gateway must do neither, or it would transform content
//! its client asked to receive as it is (RFC 9110 §7.7). Soyokaze's
//! [`Client`] is configured so ([`ClientConfig::role`]) and opens them; what
//! soyox adds is its own TLS choices (`tls.verify`, `tls.server_name`, and
//! HTTP/1.1 alone for an upgrade); see `.docs/soyox.md`.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use soyokaze::api::pool::{Pool, PoolLimits};
use soyokaze::versions::Transport;
use soyokaze::{ALPN, AnyConnection, Client, ClientConfig, Connection, ConnectionID, Error, Limits, Message, Method, Role, URL, Version};

use crate::config::{Balance, UpstreamSection};

/// The timeouts a proxied exchange is held to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Timeouts {
    /// Opening a connection, TLS included.
    pub connect: f64,
    /// From sending the request to the response's head.
    pub response: f64,
    /// One read of the response body or a tunnel waiting for more.
    pub idle: f64,
}

impl Default for Timeouts {
    /// 5 s to connect (a server that has not answered a SYN by then is
    /// likelier down than slow), 60 s for the response head and between
    /// body reads (nginx's `proxy_read_timeout`).
    fn default() -> Self {
        Self { connect: 5.0, response: 60.0, idle: 60.0 }
    }
}

impl Timeouts {
    /// The longest any timeout may be, in seconds (a year): a longer one is
    /// a mistake, and would overflow a clock reading.
    pub const MAX: f64 = 365.0 * 86_400.0;

    /// Checks that each timeout is at most [`Timeouts::MAX`] (zero, which
    /// waits for ever, is allowed except for connecting).
    ///
    /// # Errors
    ///
    /// Returns a message naming the timeout that is not.
    pub fn check(&self) -> Result<(), String> {
        for (name, value) in [("connect", self.connect), ("response", self.response), ("idle", self.idle)] {
            if value > Self::MAX {
                return Err(format!("timeouts.{name} may be at most {} s", Self::MAX));
            }
        }
        if self.connect == 0.0 {
            return Err("timeouts.connect must be above zero".into());
        }
        Ok(())
    }

    /// These timeouts with each key `section` sets replacing it.
    pub fn overlaid(self, section: &crate::config::TimeoutsSection) -> Self {
        Self {
            connect: section.connect.map_or(self.connect, |value| value.0),
            response: section.response.map_or(self.response, |value| value.0),
            idle: section.idle.map_or(self.idle, |value| value.0),
        }
    }
}

/// Where one upstream server is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamAddress {
    /// Whether it is reached over TLS.
    pub secure: bool,
    /// The host, which is also the name its certificate is checked against
    /// unless the upstream names another.
    pub host: String,
    /// The port.
    pub port: u16,
    /// A Unix socket to reach it through instead of TCP.
    pub unix: Option<PathBuf>,
}

impl UpstreamAddress {
    /// Reads a server's URL and optional socket.
    ///
    /// # Errors
    ///
    /// Returns a message for a URL that is not `http` or `https`, or that
    /// has a path, query or credentials.
    pub fn parse(url: &str, unix: Option<&str>) -> Result<Self, String> {
        let parsed = URL::parse(url).map_err(|error| format!("{url:?}: {error}"))?;
        let secure = match parsed.scheme.as_str() {
            "http" => false,
            "https" => true,
            scheme => return Err(format!("{url:?}: the scheme must be http or https, not {scheme}")),
        };
        if parsed.target != "/" || url.contains('@') {
            return Err(format!("{url:?}: an upstream server is a scheme, host and port only"));
        }
        Ok(Self { secure, host: parsed.host.trim_start_matches('[').trim_end_matches(']').to_owned(), port: parsed.port, unix: unix.map(PathBuf::from) })
    }

    /// The authority requests to it carry when they do not keep the
    /// client's `Host`.
    pub fn authority(&self) -> String {
        URL::authority_of(if self.secure { "https" } else { "http" }, &self.host, self.port)
    }

    /// The name it goes by in logs and metrics.
    pub fn label(&self) -> String {
        match &self.unix {
            Some(path) => format!("unix:{}", path.display()),
            None => format!("{}://{}", if self.secure { "https" } else { "http" }, self.authority()),
        }
    }
}

/// One upstream server and what is known of its health.
#[derive(Debug)]
pub struct Peer {
    /// Where it is.
    pub address: UpstreamAddress,
    /// [`UpstreamAddress::label`], written out once.
    pub label: String,
    /// Its share of requests.
    pub weight: u32,
    /// Requests in flight to it.
    pub outstanding: AtomicU32,
    /// Consecutive failures.
    pub failures: AtomicU32,
    /// Until when it is out of rotation after failures, in milliseconds
    /// since the group's epoch; 0 when it is in.
    pub down_until: AtomicU64,
    /// Whether the last active health check passed (true without checks).
    pub healthy: AtomicBool,
    /// Requests sent to it.
    pub requests: AtomicU64,
    /// Requests that failed to get a response from it.
    pub errors: AtomicU64,
}

impl Peer {
    /// A server that is up.
    pub fn new(address: UpstreamAddress, weight: u32) -> Self {
        Self {
            label: address.label(),
            address,
            weight,
            outstanding: AtomicU32::new(0),
            failures: AtomicU32::new(0),
            down_until: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    /// Whether it takes requests at `now` (milliseconds since the epoch).
    pub fn available(&self, now: u64) -> bool {
        self.healthy.load(Ordering::Relaxed) && self.down_until.load(Ordering::Relaxed) <= now
    }
}

/// Counts a request in flight to a peer for as long as it lives.
#[derive(Debug)]
pub struct InFlight {
    group: Arc<UpstreamGroup>,
    index: usize,
}

impl InFlight {
    /// Counts one request to `group`'s peer `index`.
    pub fn new(group: Arc<UpstreamGroup>, index: usize) -> Self {
        group.peers[index].outstanding.fetch_add(1, Ordering::Relaxed);
        group.peers[index].requests.fetch_add(1, Ordering::Relaxed);
        Self { group, index }
    }

    /// The peer.
    pub fn peer(&self) -> &Peer {
        &self.group.peers[self.index]
    }

    /// Its index in the group.
    pub fn index(&self) -> usize {
        self.index
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.group.peers[self.index].outstanding.fetch_sub(1, Ordering::Relaxed);
    }
}

/// An upstream group.
pub struct UpstreamGroup {
    /// Its name.
    pub name: String,
    /// Its servers.
    pub peers: Vec<Peer>,
    /// How one is picked.
    pub balance: Balance,
    /// The versions spoken to its servers.
    pub versions: Vec<Version>,
    /// Further servers tried after a failure that allows it.
    pub retries: u32,
    /// Consecutive failures that take a server out.
    pub max_fails: u32,
    /// How long it stays out, in seconds.
    pub fail_timeout: f64,
    /// Timeouts, which routes may override.
    pub timeouts: Timeouts,
    /// Active health checks.
    pub health: Option<crate::config::HealthSection>,
    /// Whether certificates are verified.
    pub verify: bool,
    /// The name TLS verifies, in place of each server's host.
    pub server_name: Option<String>,
    /// The largest response body taken; 0 is unbounded.
    pub max_response_body_size: u64,
    /// What dials the group's servers: resolution, Happy Eyeballs, the TLS
    /// context and the connection itself, as a proxy. One per set of
    /// timeouts a route asks for, since a connection keeps the limits it was
    /// opened with; the first is for the group's own. Routes come from the
    /// configuration, so there are as many as it names and no more.
    clients: Mutex<Vec<(Timeouts, Arc<Client>)>>,
    /// The configuration each of `clients` is made from, but for its limits.
    config: ClientConfig,
    /// Idle connections, keyed by server label.
    pub pool: Arc<Pool>,
    /// Smooth weighted round-robin state, one current weight per peer.
    weights: Mutex<Vec<i64>>,
    /// State of the generator behind `random-two`.
    random: AtomicU64,
    /// What `down_until` is counted from.
    epoch: Instant,
}

impl std::fmt::Debug for UpstreamGroup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("UpstreamGroup").field("name", &self.name).field("peers", &self.peers).field("balance", &self.balance).finish_non_exhaustive()
    }
}

impl UpstreamGroup {
    /// The group a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for an empty group, a bad URL, a zero weight, an
    /// unknown version or a version the servers' schemes cannot carry, or a
    /// CA file that cannot be read.
    pub fn from_section(section: &UpstreamSection) -> Result<Self, String> {
        if section.servers.is_empty() {
            return Err("an upstream needs at least one [[upstream.server]]".into());
        }
        let mut peers = Vec::with_capacity(section.servers.len());
        for server in &section.servers {
            if server.weight == 0 {
                return Err(format!("{:?}: weight must be at least 1", server.url));
            }
            peers.push(Peer::new(UpstreamAddress::parse(&server.url, server.unix.as_deref())?, server.weight));
        }

        let any_secure = peers.iter().any(|peer| peer.address.secure);
        let versions = match section.version.as_str() {
            "http/1.1" => vec![Version::V1_1],
            "h2" => vec![Version::V2_0],
            "h3" => vec![Version::V3_0],
            "auto" if any_secure => vec![Version::V2_0, Version::V1_1],
            "auto" => vec![Version::V1_1],
            other => return Err(format!("version {other:?} is not one of \"http/1.1\", \"h2\", \"h3\", \"auto\"")),
        };
        if versions == [Version::V3_0] && peers.iter().any(|peer| !peer.address.secure || peer.address.unix.is_some()) {
            return Err("h3 needs https servers reached over the network (QUIC), not http or Unix sockets".into());
        }
        if versions == [Version::V3_0] && !section.tls.verify {
            return Err("h3 always verifies certificates; tls.verify = false is not available for it".into());
        }

        let roots = match &section.tls.ca {
            Some(path) => Some(vec![std::fs::read(path).map_err(|error| format!("tls.ca {path:?}: {error}"))?]),
            None => None,
        };
        if let Some(roots) = &roots {
            soyokaze::tls::Format::certificate_list(roots).map_err(|error| format!("tls.ca {:?}: {error}", section.tls.ca.as_deref().unwrap_or("")))?;
        }

        let timeouts = Timeouts::default().overlaid(&section.timeouts);
        timeouts.check()?;
        if section.fail_timeout.0 > Timeouts::MAX {
            return Err(format!("fail_timeout may be at most {} s", Timeouts::MAX));
        }
        let max_response_body_size = section.max_response_body_size.0;
        let mut limits = ClientConfig::default().limits;
        limits.message = Self::limits(timeouts, max_response_body_size);
        limits.connection_timeout = timeouts.connect;

        let config = ClientConfig {
            versions: versions.clone(),
            limits,
            roots,
            cookies: false,
            hsts: false,
            alt_svc: false,
            proxy: None,
            proxy_from_environment: false,
            max_redirects: 0,
            role: Role::Proxy,
            // A client's `Expect: 100-continue` is the client's to wait on;
            // soyox sends the body as the client sends it.
            expect_timeout: 0.0,
            ..ClientConfig::default()
        };

        if let Some(health) = &section.health
            && (!health.path.starts_with('/')
                || !(0.0 < health.interval.0 && health.interval.0 <= 86_400.0)
                || !(0.0 < health.timeout.0 && health.timeout.0 <= 3600.0))
        {
            return Err(
                "health.path must begin with /, health.interval be above zero and at most a day, and health.timeout above zero and at most an hour".into()
            );
        }

        let pool = Pool::new(PoolLimits {
            per_origin: section.pool.idle_per_server,
            total: section.pool.idle_per_server.saturating_mul(peers.len()).max(1),
            idle_timeout: section.pool.idle_timeout.0,
        });
        let mut seed = [0; 8];
        let _ = soyokaze::helpers::random::Random::fill(&mut seed);
        let count = peers.len();

        Ok(Self {
            name: section.name.clone(),
            peers,
            balance: section.balance,
            versions,
            retries: section.retries,
            max_fails: section.max_fails,
            fail_timeout: section.fail_timeout.0,
            timeouts,
            health: section.health.clone(),
            verify: section.tls.verify,
            server_name: section.tls.server_name.clone(),
            max_response_body_size,
            clients: Mutex::new(vec![(timeouts, Arc::new(Client::new(config.clone())))]),
            config,
            pool,
            weights: Mutex::new(vec![0; count]),
            random: AtomicU64::new(u64::from_le_bytes(seed)),
            epoch: Instant::now(),
        })
    }

    /// The limits every connection to an upstream holds itself to.
    ///
    /// The idle timeout is the read timeout; the response timeout bounds the
    /// head; the body ceiling is the configured one (unbounded by default,
    /// since a proxied body is streamed, never held); and there is no floor
    /// on the body rate, since a slow upstream is the upstream's business
    /// and the idle timeout already bounds a stalled one.
    pub fn limits(timeouts: Timeouts, max_response_body_size: u64) -> Limits {
        let body = if max_response_body_size == 0 { u64::MAX } else { max_response_body_size };
        Limits {
            read_timeout: timeouts.idle,
            receive_timeout: timeouts.response,
            handshake_timeout: timeouts.connect,
            max_message_size: u64::MAX,
            max_message_body_size: body,
            max_decompressed_body_size: body,
            min_body_rate: 0,
            ..Limits::default()
        }
    }

    /// Milliseconds since this group was made.
    pub fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// The next number from a SplitMix64 sequence; randomness for picking,
    /// not for anything secret.
    pub fn next_random(&self) -> u64 {
        let mut z = self.random.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Picks a server for a request, leaving out those in `tried`.
    ///
    /// Only servers that are up are picked. When none is, the one that comes
    /// back soonest is tried anyway: a whole group marked down by a brief
    /// blip would otherwise refuse every request until its timeouts ran
    /// out, while one attempt costs little. `None` once every server has
    /// been tried.
    pub fn pick(&self, tried: &[usize]) -> Option<usize> {
        let now = self.now();
        let candidates: Vec<usize> = (0..self.peers.len()).filter(|index| !tried.contains(index)).collect();
        if candidates.is_empty() {
            return None;
        }
        let up: Vec<usize> = candidates.iter().copied().filter(|&index| self.peers[index].available(now)).collect();
        if up.is_empty() {
            return candidates
                .into_iter()
                .min_by_key(|&index| (!self.peers[index].healthy.load(Ordering::Relaxed), self.peers[index].down_until.load(Ordering::Relaxed)));
        }

        match self.balance {
            Balance::RoundRobin => {
                let mut weights = self.weights.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let total: i64 = up.iter().map(|&index| i64::from(self.peers[index].weight)).sum();
                let mut best = up[0];
                for &index in &up {
                    weights[index] += i64::from(self.peers[index].weight);
                    if weights[index] > weights[best] {
                        best = index;
                    }
                }
                weights[best] -= total;
                Some(best)
            }
            Balance::LeastRequests => {
                let start = (self.next_random() % up.len() as u64) as usize;
                up.iter().cycle().skip(start).take(up.len()).copied().min_by(|&a, &b| self.load(a).total_cmp(&self.load(b)))
            }
            Balance::RandomTwo => {
                let first = self.weighted(&up);
                let second = self.weighted(&up);
                Some(if self.load(second) < self.load(first) { second } else { first })
            }
        }
    }

    /// Requests in flight to a server for its weight.
    pub fn load(&self, index: usize) -> f64 {
        let peer = &self.peers[index];
        f64::from(peer.outstanding.load(Ordering::Relaxed)) / f64::from(peer.weight)
    }

    /// A server from `among` at random, in proportion to its weight.
    pub fn weighted(&self, among: &[usize]) -> usize {
        let total: u64 = among.iter().map(|&index| u64::from(self.peers[index].weight)).sum();
        let mut point = self.next_random() % total.max(1);
        for &index in among {
            let weight = u64::from(self.peers[index].weight);
            if point < weight {
                return index;
            }
            point -= weight;
        }
        among[0]
    }

    /// Records a failure to get a response from server `index`: after
    /// `max_fails` in a row it is out of rotation for `fail_timeout`.
    pub fn failed(&self, index: usize) {
        let peer = &self.peers[index];
        peer.errors.fetch_add(1, Ordering::Relaxed);
        let failures = peer.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if self.max_fails > 0 && failures >= self.max_fails {
            peer.down_until.store(self.now() + (self.fail_timeout * 1000.0) as u64, Ordering::Relaxed);
            peer.failures.store(0, Ordering::Relaxed);
        }
    }

    /// Records a response from server `index`.
    pub fn succeeded(&self, index: usize) {
        self.peers[index].failures.store(0, Ordering::Relaxed);
    }

    /// A connection to server `index`: an idle one pooled under `key` when
    /// there is one, or a new one. No key asks for a new one speaking
    /// HTTP/1.1 whatever the group prefers, for an upgrade.
    ///
    /// # Errors
    ///
    /// As [`UpstreamGroup::open`]; [`Error::Timeout`] past the connect
    /// timeout.
    pub async fn connection(&self, index: usize, timeouts: Timeouts, key: Option<&str>) -> Result<(AnyConnection, bool), Error> {
        if let Some(connection) = key.and_then(|key| self.pool.take(key)) {
            return Ok((connection, true));
        }
        let peer = &self.peers[index];
        let opening = self.open(&peer.address, timeouts, key.is_none());
        match soyokaze::helpers::sync::Timeout::within(timeouts.connect, opening).await {
            Ok(result) => result.map(|connection| (connection, false)),
            Err(_) => Err(Error::Timeout(format!("connecting to {} took longer than {} s", peer.label, timeouts.connect))),
        }
    }

    /// The client that opens connections held to `timeouts`, made the first
    /// time they are asked for.
    pub fn client(&self, timeouts: Timeouts) -> Arc<Client> {
        let mut clients = self.clients.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, client)) = clients.iter().find(|(held, _)| *held == timeouts) {
            return Arc::clone(client);
        }
        let mut config = self.config.clone();
        config.limits.message = Self::limits(timeouts, self.max_response_body_size);
        config.limits.connection_timeout = timeouts.connect;
        let client = Arc::new(Client::new(config));
        clients.push((timeouts, Arc::clone(&client)));
        client
    }

    /// Opens a connection to `address`, as a proxy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when it cannot be reached, [`Error::TLS`] when
    /// the handshake fails, and [`Error::Version`] when no version is agreed.
    pub async fn open(&self, address: &UpstreamAddress, timeouts: Timeouts, http1: bool) -> Result<AnyConnection, Error> {
        let versions: Vec<Version> = match http1 {
            true if self.versions.contains(&Version::V1_1) => vec![Version::V1_1],
            true => return Err(Error::Version("an upgrade needs HTTP/1.1, and this upstream speaks only HTTP/2 or HTTP/3".into())),
            false => self.versions.clone(),
        };
        let client = self.client(timeouts);
        let authority = address.authority();
        let id = ConnectionID(Bytes::from(address.label()));
        let name = self.server_name.clone().unwrap_or_else(|| address.host.clone());

        if versions == [Version::V3_0] {
            // The servers' addresses, with the certificate checked against
            // `name`, which `tls.server_name` may set apart from the host.
            let addresses = client.resolve(&address.host, address.port).await?;
            return client.connect_quic_to(&name, &addresses, id, &authority).await;
        }

        let transport: Box<dyn Transport> = match &address.unix {
            Some(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
            None => Box::new(client.dial_tcp(&address.host, address.port).await?),
        };

        if !address.secure {
            let version = match versions.as_slice() {
                [Version::V2_0] => Version::V2_0,
                _ => Version::V1_1,
            };
            return client.assemble(version, transport, id, &authority).await;
        }

        let connector = client.connector()?;
        let mut configuration = connector.configure().map_err(|error| Error::TLS(error.to_string()))?;
        if http1 {
            configuration.set_alpn_protos(b"\x08http/1.1").map_err(|error| Error::TLS(error.to_string()))?;
        }
        if !self.verify {
            configuration.set_verify(boring::ssl::SslVerifyMode::NONE);
            configuration.set_verify_hostname(false);
        }
        let literal = name.parse::<IpAddr>().is_ok();
        if literal {
            configuration.set_use_server_name_indication(false);
        }
        let stream = soyokaze::tls::TLSStream::connect(configuration, &name, transport).await?;
        let version = ALPN::negotiated(stream.ssl().selected_alpn_protocol(), &versions)?;
        let security = soyokaze::Security::of(stream.ssl());
        Ok(client.assemble(version, Box::new(stream), id, &authority).await?.with_security(security))
    }

    /// What idle connections to server `index` opened under `timeouts` are
    /// pooled by. The timeouts are part of it because a connection keeps
    /// the read and receive timeouts it was opened with, so one opened for
    /// a route with short timeouts must not serve a route with long ones.
    pub fn pool_key(&self, index: usize, timeouts: Timeouts) -> String {
        format!("{} {} {} {}", self.peers[index].label, timeouts.connect, timeouts.response, timeouts.idle)
    }

    /// Hands a connection back after an exchange whose response is
    /// `response`: to the pool, under `key`, when it can carry another request, closed
    /// otherwise. An HTTP/1.1 connection whose response body is still
    /// arriving goes back from a task of its own once the body has been
    /// read or let go of.
    pub async fn release(&self, key: &str, connection: AnyConnection, response: &Message) {
        let mut connection = connection;
        if !matches!(connection, AnyConnection::H1(_)) {
            self.pool.put(key, connection);
            return;
        }
        if !self.pool.enabled() || !connection.reusable() {
            connection.close().await;
            return;
        }
        if !matches!(response.body, Some(soyokaze::Body::Stream(_))) {
            self.pool.put(key, connection);
            return;
        }
        let pool = Arc::downgrade(&self.pool);
        let key = key.to_owned();
        tokio::spawn(async move {
            connection.settle().await;
            match pool.upgrade() {
                Some(pool) if connection.reusable() => pool.put(&key, connection),
                _ => connection.close().await,
            }
        });
    }

    /// Lets go of a connection an exchange failed on: an HTTP/1.1 one is
    /// closed, since what it reads next may belong to the failed exchange;
    /// a multiplexed one goes back to the pool, which keeps it only if it
    /// can still carry requests.
    pub async fn abandon(&self, key: &str, connection: AnyConnection) {
        let mut connection = connection;
        match connection {
            AnyConnection::H1(_) => connection.close().await,
            _ => self.pool.put(key, connection),
        }
    }

    /// Lets go of a connection an exchange timed out on: closed, or for a
    /// shared HTTP/2 one no longer lent, since its server may be gone.
    pub fn retire(&self, key: &str, connection: AnyConnection) {
        self.pool.retire(key, connection);
    }

    /// Checks server `index` once, as `[upstream.health]` says, and records
    /// the outcome.
    pub async fn check_health(&self, index: usize) {
        let Some(health) = &self.health else {
            return;
        };
        let peer = &self.peers[index];
        let timeouts = Timeouts { connect: health.timeout.0, response: health.timeout.0, idle: health.timeout.0 };
        let checking = async {
            let mut connection = self.open(&peer.address, timeouts, false).await?;
            let mut request = Message::request(Method::GET, health.path.as_str(), connection.version());
            request.security.secure = peer.address.secure;
            request.headers.set("user-agent", "soyox-health-check");
            let response = connection.request(request, 8).await;
            connection.close().await;
            response
        };
        let healthy = match soyokaze::helpers::sync::Timeout::within(health.timeout.0, checking).await {
            Ok(Ok(response)) => {
                let status = response.status_code.unwrap_or(0);
                if health.expect.is_empty() { (200..400).contains(&status) } else { health.expect.contains(&status) }
            }
            _ => false,
        };
        peer.healthy.store(healthy, Ordering::Relaxed);
    }

    /// Runs health checks every interval for as long as the group exists,
    /// on the current runtime, each server's on their own so that one that
    /// does not answer delays no other's. Does nothing without
    /// `[upstream.health]`.
    pub fn start_health_checks(self: &Arc<Self>) {
        let Some(health) = &self.health else {
            return;
        };
        for index in 0..self.peers.len() {
            let mut ticks = tokio::time::interval(Duration::from_secs_f64(health.interval.0));
            // A check that outlasts the interval is followed by the next one
            // at once, not by every one it overran.
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let group = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    ticks.tick().await;
                    let Some(group) = group.upgrade() else {
                        return;
                    };
                    group.check_health(index).await;
                }
            });
        }
    }
}
