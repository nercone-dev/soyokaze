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
    pub connections: std::sync::atomic::AtomicU32,
    /// The per-address bookkeeping.
    pub state: std::sync::Mutex<GateState>,
}

impl Gate {
    /// The IPv6 prefix length [`Gate::new`] groups addresses by.
    ///
    /// RFC 6177 and RIPE-690 make a `/64` the smallest block one end site is
    /// assigned, so it is the narrowest grouping that still treats one
    /// subscriber as one peer.
    pub const IPV6_PREFIX: u8 = 64;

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
            }),
        })
    }

    /// How many connections are open right now.
    pub fn count(&self) -> u32 {
        self.connections.load(std::sync::atomic::Ordering::Acquire)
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
    /// arriving over both families. Any other IPv6 address is cut down to its
    /// first [`Gate::ipv6_prefix`] bits.
    pub fn key(&self, ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V4(_) => ip,
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return std::net::IpAddr::V4(v4);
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
    /// address to limit by. So does a gate with no per-address limit
    /// configured, which then takes no lock and remembers nothing.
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

        let ip = ip.filter(|_| self.per_address()).map(|ip| self.key(ip));

        if let Some(ip) = ip {
            let mut state = Lock::on(&self.state);

            let count = state.per_ip.get(&ip).copied().unwrap_or(0);
            let over_ip = self.max_connections_per_ip != 0 && count >= self.max_connections_per_ip;

            if over_ip || (!self.max_connection_rate.is_empty() && !self.rate(&mut state, ip, now)) {
                drop(state);
                self.connections.fetch_sub(1, Ordering::AcqRel);
                return None;
            }

            if !self.max_connection_rate.is_empty() {
                self.bound_history(&mut state, ip);
            }
            *state.per_ip.entry(ip).or_insert(0) += 1;
        }

        Some(Permit { gate: Arc::clone(self), ip })
    }

    /// Whether an address is within every rate limit, recording the attempt
    /// when it is.
    ///
    /// Entries older than the longest window are dropped as they are found.
    pub fn rate(&self, state: &mut GateState, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let window = self.window();
        let record = state.history.entry(ip).or_default();

        while record.front().is_some_and(|front| now.duration_since(*front).as_secs_f64() > window) {
            record.pop_front();
        }

        for &(period, count) in &self.max_connection_rate {
            let recent = record.iter().filter(|at| now.duration_since(**at).as_secs_f64() <= period).count() as u32;
            if recent >= count {
                return false;
            }
        }

        record.push_back(now);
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

    /// Gives a connection's slot back.
    ///
    /// Called by [`Permit`] on drop; there is rarely a reason to call it
    /// directly, and doing so alongside a live permit would double-count.
    pub fn release(&self, ip: Option<std::net::IpAddr>) {
        self.connections.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);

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
        let window = self.window();
        let mut state = Lock::on(&self.state);

        state.history.retain(|_, record| {
            while record.front().is_some_and(|front| now.duration_since(*front).as_secs_f64() > window) {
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
pub struct Permit {
    /// The gate the slot belongs to.
    pub gate: Arc<Gate>,
    /// The address, as [`Gate::key`] grouped it, the slot was counted
    /// against; `None` when nothing was counted per address.
    pub ip: Option<std::net::IpAddr>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.release(self.ip);
    }
}
