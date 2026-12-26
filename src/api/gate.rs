//! Admission control for incoming connections.
//!
//! A [`Gate`] decides whether a connection may proceed the moment it is
//! accepted and before it negotiates, so a refused connection costs an accept
//! and nothing more; a [`Permit`] is a connection's claim on a slot, given back
//! when it drops.
//! Nothing here knows about HTTP or the server around it — it counts
//! connections by address and by rate, and that is all.
//!
//! An "address" here is a [`Gate::key`]: an IPv4 address as it is, an
//! IPv4-mapped IPv6 address as the IPv4 address it carries, and any other IPv6
//! address as the network of [`Gate::ipv6_prefix`] bits it belongs to. One
//! subscriber is routinely handed a whole `/64`, so counting each `/128`
//! apart would hand one peer 2^64 separate allowances.

use std::sync::Arc;

use crate::helpers::sync::Lock;

/// The per-address bookkeeping a [`Gate`] keeps behind its lock.
pub struct GateState {
    /// How many connections each address, as [`Gate::key`] groups it,
    /// currently holds.
    pub per_ip: std::collections::HashMap<std::net::IpAddr, u32>,
    /// Every time each address connected, within the rate window.
    pub history: std::collections::HashMap<std::net::IpAddr, std::collections::VecDeque<std::time::Instant>>,
    /// When the history was last swept of addresses that aged out; see
    /// [`Gate::admit`].
    pub swept: Option<std::time::Instant>,
}

/// Admission control for incoming connections.
///
/// Checked as a connection is accepted and before it negotiates, so a refused
/// connection costs an accept and nothing more, and a connection that never
/// speaks is counted like any other. Shared across every listener and worker,
/// so the totals are for the server as a whole rather than per port.
///
/// The total count is an atomic, since every connection touches it; the
/// per-address tallies sit behind a lock, since they are only consulted for a
/// connection whose address is known.
pub struct Gate {
    /// The connections that may be open at once. Zero is unbounded.
    pub max_connections: u32,
    /// The connections one address may have open. Zero is unbounded.
    pub max_connections_per_ip: u32,
    /// Rate limits as `[(period in seconds, count), ...]`.
    pub max_connection_rate: Vec<(f64, u32)>,
    /// The addresses whose history is remembered.
    pub max_connection_history: usize,
    /// How many leading bits of an IPv6 address name one peer; see
    /// [`Gate::key`]. 128 counts every address apart.
    pub ipv6_prefix: u8,

    /// The longest period in [`Gate::max_connection_rate`], which is how far
    /// back history has to be kept.
    pub window: f64,

    /// How many connections are open right now.
    ///
    /// Private, like [`Gate::state`], so that only [`Gate::admit`] and a
    /// dropped [`Permit`] move it: a count changed from outside could wrap or
    /// drift and lock every connection out.
    connections: std::sync::atomic::AtomicU32,
    /// The per-address bookkeeping.
    state: std::sync::Mutex<GateState>,
}

impl Gate {
    /// The IPv6 prefix length [`Gate::new`] groups addresses by.
    ///
    /// RFC 6177 and RIPE-690 make a `/64` the smallest block one end site is
    /// assigned, so it is the narrowest grouping that still treats one
    /// subscriber as one peer.
    pub const IPV6_PREFIX: u8 = 64;

    /// RFC 6052 §2.1's Well-Known Prefix for IPv4-embedded IPv6 addresses,
    /// `64:ff9b::/96`, whose last 32 bits are the IPv4 address.
    pub const NAT64_PREFIX: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);

    /// A gate with these limits, grouping IPv6 by [`Gate::IPV6_PREFIX`].
    pub fn new(max_connections: u32, max_connections_per_ip: u32, max_connection_rate: Vec<(f64, u32)>, max_connection_history: usize) -> Arc<Self> {
        Self::with_prefix(max_connections, max_connections_per_ip, max_connection_rate, max_connection_history, Self::IPV6_PREFIX)
    }

    /// A gate with these limits, grouping IPv6 addresses by the first
    /// `ipv6_prefix` bits. Anything past 128 is taken as 128.
    pub fn with_prefix(max_connections: u32, max_connections_per_ip: u32, max_connection_rate: Vec<(f64, u32)>, max_connection_history: usize, ipv6_prefix: u8) -> Arc<Self> {
        Arc::new(Self {
            window: max_connection_rate.iter().map(|(period, _)| *period).fold(0.0, f64::max),
            max_connections,
            max_connections_per_ip,
            max_connection_rate,
            max_connection_history,
            ipv6_prefix: ipv6_prefix.min(128),
            connections: std::sync::atomic::AtomicU32::new(0),
            state: std::sync::Mutex::new(GateState {
                per_ip: std::collections::HashMap::new(),
                history: std::collections::HashMap::new(),
                swept: None,
            }),
        })
    }

    /// How many connections are open right now.
    pub fn count(&self) -> u32 {
        self.connections.load(std::sync::atomic::Ordering::Acquire)
    }

    /// How many connections `ip`, as [`Gate::key`] groups it, holds right
    /// now. Only addresses counted per address (see [`Gate::per_address`])
    /// are tallied.
    pub fn count_for(&self, ip: std::net::IpAddr) -> u32 {
        Lock::on(&self.state).per_ip.get(&self.key(ip)).copied().unwrap_or(0)
    }

    /// How many addresses have rate history remembered right now.
    pub fn remembered(&self) -> usize {
        Lock::on(&self.state).history.len()
    }

    /// The longest rate limit period, and so how far back history is kept.
    pub fn window(&self) -> f64 {
        self.window
    }

    /// Whether any limit is kept per address, and so whether an address has
    /// to be looked up at all.
    pub fn per_address(&self) -> bool {
        self.max_connections_per_ip != 0 || !self.max_connection_rate.is_empty()
    }

    /// The peer an address is counted as.
    ///
    /// An IPv4 address stands for itself. An IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`, which a dual-stack socket reports IPv4 peers as) is
    /// the IPv4 address it carries, so one peer is not counted twice for
    /// arriving over both families. An address in RFC 6052's well-known
    /// NAT64 prefix ([`Gate::NAT64_PREFIX`], `64:ff9b::/96`) is likewise the
    /// IPv4 client it carries, so the clients a translator maps there are not
    /// all one peer. Any other IPv6 address is cut down to its first
    /// [`Gate::ipv6_prefix`] bits.
    pub fn key(&self, ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V4(_) => ip,
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return std::net::IpAddr::V4(v4);
                }

                let bits = u128::from(v6);
                if bits >> 32 == u128::from(Self::NAT64_PREFIX) >> 32 {
                    return std::net::IpAddr::V4(std::net::Ipv4Addr::from(bits as u32));
                }

                let mask = u128::MAX.checked_shl(128 - u32::from(self.ipv6_prefix)).unwrap_or(0);
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }

    /// Admits a connection, or refuses it.
    ///
    /// `None` means turn the connection away. A [`Permit`] means it may
    /// proceed, and releases its slot when dropped — so holding the permit for
    /// as long as the connection lives, from the accept that produced it right
    /// through the handshake, is what keeps the count honest.
    ///
    /// An `ip` of `None` skips the per-address checks; a Unix socket has no
    /// address to limit by, and a connection behind a load balancer has one
    /// only once its PROXY header has been read, when [`Permit::claim`] makes
    /// those checks. So does a gate with no per-address limit configured,
    /// which then takes no lock and remembers nothing.
    ///
    /// Once per rate window, an admission also [`Gate::sweep`]s the history,
    /// so addresses that stopped connecting are forgotten without anyone
    /// having to schedule a sweep.
    pub fn admit(self: &Arc<Self>, ip: Option<std::net::IpAddr>, now: std::time::Instant) -> Option<Permit> {
        use std::sync::atomic::Ordering;

        loop {
            let current = self.connections.load(Ordering::Acquire);
            if self.max_connections != 0 && current >= self.max_connections {
                return None;
            }
            if self
                .connections
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        let permit = Permit { gate: Arc::clone(self), ip: None };
        match ip {
            Some(ip) => permit.claim(ip, now),
            None => Some(permit),
        }
    }

    /// Counts a connection against `ip`, already grouped by [`Gate::key`],
    /// unless a per-address limit refuses it.
    fn count_address(&self, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let mut state = Lock::on(&self.state);

        if !self.max_connection_rate.is_empty() && state.swept.is_none_or(|swept| now.saturating_duration_since(swept).as_secs_f64() > self.window()) {
            Self::prune(&mut state, self.window(), now);
            state.swept = Some(now);
        }

        let count = state.per_ip.get(&ip).copied().unwrap_or(0);
        let over_ip = self.max_connections_per_ip != 0 && count >= self.max_connections_per_ip;

        if over_ip || (!self.max_connection_rate.is_empty() && !self.rate(&mut state, ip, now)) {
            return false;
        }

        if !self.max_connection_rate.is_empty() {
            self.bound_history(&mut state, ip);
        }
        *state.per_ip.entry(ip).or_insert(0) += 1;
        true
    }

    /// Whether an address is within every rate limit, recording the attempt
    /// when it is.
    ///
    /// Entries older than the longest window are dropped as they are found.
    /// A refused attempt is not recorded, and an address seen for the first
    /// time gets an entry only once it is admitted — otherwise a limit with a
    /// count of zero, which refuses everyone, would still remember every
    /// address that tried.
    pub fn rate(&self, state: &mut GateState, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let window = self.window();
        let empty = std::collections::VecDeque::new();
        let record = match state.history.get_mut(&ip) {
            Some(record) => {
                while record.front().is_some_and(|front| now.saturating_duration_since(*front).as_secs_f64() > window) {
                    record.pop_front();
                }
                &*record
            }
            None => &empty,
        };

        // A record is appended to in time order, so the attempts older than
        // a period are a prefix of it, found by halving rather than a walk:
        // the lock this runs under is shared by every accept.
        for &(period, count) in &self.max_connection_rate {
            let recent = record.len() - record.partition_point(|at| now.saturating_duration_since(*at).as_secs_f64() > period);
            if recent >= count as usize {
                return false;
            }
        }

        // Kept in time order even if a caller's `now` steps back, which
        // the pruning above and the search here both rely on.
        let record = state.history.entry(ip).or_default();
        let at = record.back().map_or(now, |last| now.max(*last));
        record.push_back(at);
        true
    }

    /// Bounds how many addresses are remembered, never evicting `keep`.
    ///
    /// Without this, a flood from many addresses would grow the history
    /// without bound — the rate limiter itself becoming the way in.
    ///
    /// Whichever addresses were seen least recently go first. Ordering by the
    /// most recent attempt rather than the oldest matters: an address that is
    /// still hammering away always has the newest last attempt, so it is the
    /// last to be forgotten, where ordering by the oldest attempt would forget
    /// exactly the address with the longest history — the one being limited.
    ///
    /// Once over the bound, an eighth of it is cleared in one pass rather than
    /// one address at a time, so a stream of new addresses costs one scan of
    /// the map per eighth of the bound instead of one per address.
    pub fn bound_history(&self, state: &mut GateState, keep: std::net::IpAddr) {
        let cap = self.max_connection_history.max(self.max_connections as usize);

        if state.history.len() <= cap {
            return;
        }

        let target = cap - cap / 8;
        let excess = state.history.len() - target;

        let mut seen: Vec<(std::time::Instant, std::net::IpAddr)> = state
            .history
            .iter()
            .filter(|(address, _)| **address != keep)
            .filter_map(|(address, record)| record.back().map(|last| (*last, *address)))
            .collect();

        let excess = excess.min(seen.len());
        if excess == 0 {
            return;
        }

        if excess < seen.len() {
            seen.select_nth_unstable(excess - 1);
        }

        for (_, victim) in &seen[..excess] {
            state.history.remove(victim);
        }
    }

    /// Takes one connection off the total.
    ///
    /// Stops at zero rather than wrapping: a wrapped count reads as
    /// `u32::MAX` open connections and would refuse everyone from then on.
    fn uncount(&self) {
        use std::sync::atomic::Ordering;

        let _ = self.connections.try_update(Ordering::AcqRel, Ordering::Acquire, |current| current.checked_sub(1));
    }

    /// Gives a connection's slot back.
    ///
    /// Private: only a [`Permit`] gives a slot back, as it drops, so a slot
    /// can be released exactly once and only after it was taken.
    fn release(&self, ip: Option<std::net::IpAddr>) {
        self.uncount();

        if let Some(ip) = ip {
            let mut state = Lock::on(&self.state);
            if let Some(count) = state.per_ip.get_mut(&ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_ip.remove(&ip);
                }
            }
        }
    }

    /// Drops rate history that has aged out.
    ///
    /// [`Gate::admit`] prunes as it goes, so this is only needed to reclaim
    /// memory on a server that has gone quiet.
    pub fn sweep(&self, now: std::time::Instant) {
        let mut state = Lock::on(&self.state);
        Self::prune(&mut state, self.window(), now);
        state.swept = Some(now);
    }

    /// Drops every attempt in `state` older than `window` seconds, and every
    /// address left with none.
    fn prune(state: &mut GateState, window: f64, now: std::time::Instant) {
        state.history.retain(|_, record| {
            while record.front().is_some_and(|front| now.saturating_duration_since(*front).as_secs_f64() > window) {
                record.pop_front();
            }
            !record.is_empty()
        });
    }
}

/// A connection's claim on a [`Gate`] slot.
///
/// Holding it is what keeps the connection counted; dropping it gives the slot
/// back. Keep it alive for as long as the connection is.
///
/// Only [`Gate::admit`] makes one, and its fields are private, so a permit
/// cannot be forged to give back a slot that was never taken.
pub struct Permit {
    /// The gate the slot belongs to.
    gate: Arc<Gate>,
    /// The address, as [`Gate::key`] grouped it, the slot was counted
    /// against; `None` when nothing was counted per address.
    ip: Option<std::net::IpAddr>,
}

impl Permit {
    /// Counts the connection against `ip` as well, for a slot taken before
    /// its address was known ([`Gate::admit`] given `None`).
    ///
    /// `None` means a per-address limit turns the connection away, and the
    /// slot is given back. A permit already counted against an address is
    /// returned as it is.
    pub fn claim(mut self, ip: std::net::IpAddr, now: std::time::Instant) -> Option<Self> {
        if self.ip.is_none() && self.gate.per_address() {
            let ip = self.gate.key(ip);
            if !self.gate.count_address(ip, now) {
                return None;
            }
            self.ip = Some(ip);
        }

        Some(self)
    }

    /// The gate the slot belongs to.
    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    /// The address, as [`Gate::key`] grouped it, the slot was counted
    /// against; `None` when nothing was counted per address.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        self.ip
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.release(self.ip);
    }
}
