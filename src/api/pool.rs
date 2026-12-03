//! Connections kept open between requests, by origin.
//!
//! A [`Pool`] holds connections nobody is using, keyed by the origin they
//! were dialled for, so the next request to that origin can skip the TCP and
//! TLS (or QUIC) handshake. It knows nothing about how a connection was made
//! or what goes over it: it hands one out ([`Pool::take`]), takes one back
//! ([`Pool::put`]), and closes what has waited too long or would not fit.
//!
//! An HTTP/1.x or HTTP/3 connection is lent to one request at a time:
//! several requests to one origin at once each get a connection of their
//! own. An HTTP/2 connection is shared instead: the pool keeps one per
//! origin and lends a handle on it, with a stream reserved
//! ([`H2Connection::reserve`]), to every request while the connection has
//! streams to spare, below the peer's
//! `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §6.5.2), and stops lending it
//! once the peer sends GOAWAY (§6.8). Requests past the ceiling get a
//! connection of their own, as RFC 9113 §9.1 lets a client open more than
//! one connection to an origin when it needs them.
//!
//! HTTP/3 is not shared because the QUIC stack does not say how many
//! streams the peer still allows; a request opened past that would wait for
//! credit that may come late, where a second connection would not.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::helpers::sync::{Lock, Timeout};
use crate::versions::connection::{AnyConnection, Connection};
#[cfg(doc)]
use crate::versions::h2::H2Connection;

/// How many idle connections a [`Pool`] keeps, and for how long.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PoolLimits {
    /// The most idle connections kept for one origin. Zero keeps none, which
    /// turns pooling off.
    pub per_origin: usize,
    /// The most idle connections kept across every origin.
    pub total: usize,
    /// In seconds, how long a connection may sit idle before it is closed.
    /// Zero keeps it until the caps push it out or the peer closes it.
    pub idle_timeout: f64,
}

impl PoolLimits {
    /// The default for [`PoolLimits::per_origin`].
    pub const PER_ORIGIN: usize = 8;
    /// The default for [`PoolLimits::total`].
    pub const TOTAL: usize = 64;
    /// The default for [`PoolLimits::idle_timeout`], in seconds: under the
    /// keep-alive timeouts servers commonly use (nginx's 75 s), so a pooled
    /// connection is usually closed here before the server closes it.
    pub const IDLE_TIMEOUT: f64 = 30.0;

    /// A pool for small memory: at most 2 idle connections per origin and 8
    /// in all, each kept for [`PoolLimits::IDLE_TIMEOUT`].
    ///
    /// An idle connection holds its state and, over TLS, its session; 2 per
    /// origin is the persistent-connection limit RFC 2616 §8.1.4 once set,
    /// which still lets a request go out while another's connection is busy.
    pub fn compact() -> Self {
        Self { per_origin: 2, total: 8, idle_timeout: Self::IDLE_TIMEOUT }
    }
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self { per_origin: Self::PER_ORIGIN, total: Self::TOTAL, idle_timeout: Self::IDLE_TIMEOUT }
    }
}

/// A connection waiting in a [`Pool`], and since when.
struct Idle {
    connection: AnyConnection,
    since: Instant,
}

/// An HTTP/2 connection the pool lends to several requests at once.
struct Shared {
    /// The pool's own handle, idle since `since` when nothing is lent.
    idle: Idle,
    /// How many handles are out with a request.
    lent: usize,
}

/// What a [`Pool`] keeps behind its lock.
#[derive(Default)]
struct Shelves {
    origins: HashMap<String, VecDeque<Idle>>,
    count: usize,
    /// One shared HTTP/2 connection per origin, kept apart from the idle
    /// ones and not counted in `count`; there are at most
    /// [`PoolLimits::total`] of them.
    shared: HashMap<String, Shared>,
    /// Whether a task is closing connections as they time out.
    sweeping: bool,
}

/// Idle connections, by origin.
pub struct Pool {
    shelves: Mutex<Shelves>,
    limits: PoolLimits,
}

impl Pool {
    /// An empty pool held to `limits`.
    pub fn new(limits: PoolLimits) -> Arc<Self> {
        Arc::new(Self { shelves: Mutex::new(Shelves::default()), limits })
    }

    /// The limits this pool keeps to.
    pub fn limits(&self) -> PoolLimits {
        self.limits
    }

    /// Whether the pool keeps anything at all.
    pub fn enabled(&self) -> bool {
        self.limits.per_origin > 0 && self.limits.total > 0
    }

    /// How many connections are idle in the pool, shared HTTP/2 connections
    /// with no request on them included.
    pub fn idle(&self) -> usize {
        let shelves = Lock::on(&self.shelves);
        shelves.count + shelves.shared.values().filter(|shared| shared.lent == 0).count()
    }

    /// How many requests hold a handle on the shared HTTP/2 connection for
    /// `origin`; zero when there is none.
    pub fn lent(&self, origin: &str) -> usize {
        Lock::on(&self.shelves).shared.get(origin).map_or(0, |shared| shared.lent)
    }

    /// Takes the connection returned most recently for `origin`, if one is
    /// still usable.
    ///
    /// The newest is taken because it is the least likely to have been closed
    /// by the peer meanwhile. Each candidate is checked with
    /// [`AnyConnection::quiet`] before it is handed out, so one the server
    /// closed, or wrote something to while it sat idle, is not reused.
    /// Connections that timed out or fail the check are closed on the way.
    ///
    /// A shared HTTP/2 connection for `origin` with a stream to spare comes
    /// first, as another handle on it; see the module's documentation.
    pub fn take(&self, origin: &str) -> Option<AnyConnection> {
        let mut stale = Vec::new();
        let now = Instant::now();

        let found = {
            let mut shelves = Lock::on(&self.shelves);
            let mut found = None;

            if let Some(shared) = shelves.shared.get_mut(origin) {
                let usable = shared.idle.connection.reusable() && (shared.lent > 0 || self.fresh(&shared.idle, now));
                let reserved = match &shared.idle.connection {
                    AnyConnection::H2(connection) if usable => connection.reserve(),
                    _ => None,
                };

                if let Some(handle) = reserved {
                    shared.lent += 1;
                    return Some(AnyConnection::H2(handle));
                }

                // Gone for good: no new stream may open on it. Requests
                // still on it keep it alive through their handles; only
                // one nobody holds is closed.
                if !usable
                    && let Some(shared) = shelves.shared.remove(origin)
                    && shared.lent == 0
                {
                    stale.push(shared.idle.connection);
                }
            }

            // Only what comes off a shelf was counted in `count`; a shared
            // connection, closed above, was not.
            let mut taken = 0;
            if let Some(shelf) = shelves.origins.get_mut(origin) {
                while let Some(mut idle) = shelf.pop_back() {
                    taken += 1;
                    if self.fresh(&idle, now) && idle.connection.quiet() {
                        found = Some(idle.connection);
                        break;
                    }
                    stale.push(idle.connection);
                }
            }

            shelves.count -= taken;
            if shelves.origins.get(origin).is_some_and(VecDeque::is_empty) {
                shelves.origins.remove(origin);
            }
            found
        };

        Self::discard(stale);
        found
    }

    /// Closes connections the pool lets go of.
    ///
    /// Closed properly — a TLS connection sends `close_notify` first (RFC
    /// 8446 §6.1) — on a task of their own, so nothing waits on a peer under
    /// the pool's lock. Outside a runtime they are dropped, which closes the
    /// transport without it.
    pub fn discard(connections: Vec<AnyConnection>) {
        if connections.is_empty() {
            return;
        }

        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(async move {
                for mut connection in connections {
                    connection.close().await;
                }
            })),
            Err(_) => drop(connections),
        }
    }

    /// Puts a connection back for `origin`, to be handed out again.
    ///
    /// A connection that cannot carry another request is dropped, which
    /// closes it, and so is one the pool is turned off for. Past
    /// [`PoolLimits::per_origin`] the oldest connection for the origin is
    /// closed to make room, and past [`PoolLimits::total`] the oldest of all.
    ///
    /// A handle on the origin's shared HTTP/2 connection is let go of rather
    /// than kept or closed: the pool holds a handle of its own, and closing
    /// would end the other requests' streams too. An HTTP/2 connection put
    /// back where none is shared becomes the shared one.
    pub fn put(self: &Arc<Self>, origin: &str, connection: AnyConnection) {
        {
            let mut shelves = Lock::on(&self.shelves);
            if let Some(shared) = shelves.shared.get_mut(origin)
                && shared.idle.connection.same(&connection)
            {
                shared.lent = shared.lent.saturating_sub(1);
                if shared.lent == 0 {
                    shared.idle.since = Instant::now();
                }
                return;
            }
        }

        if !self.enabled() || !connection.reusable() {
            Self::discard(vec![connection]);
            return;
        }

        let mut evicted = Vec::new();
        let sweep = {
            let mut guard = Lock::on(&self.shelves);
            let shelves = &mut *guard;

            if matches!(connection, AnyConnection::H2(_)) && !shelves.shared.contains_key(origin) && shelves.shared.len() < self.limits.total {
                shelves.shared.insert(origin.to_owned(), Shared { idle: Idle { connection, since: Instant::now() }, lent: 0 });
                let sweep = !shelves.sweeping && Timeout::armed(self.limits.idle_timeout);
                shelves.sweeping |= sweep;
                drop(guard);
                if sweep {
                    self.sweep();
                }
                return;
            }
            let shelf = shelves.origins.entry(origin.to_owned()).or_default();
            shelf.push_back(Idle { connection, since: Instant::now() });

            let mut added: isize = 1;
            while shelf.len() > self.limits.per_origin {
                evicted.extend(shelf.pop_front().map(|idle| idle.connection));
                added -= 1;
            }
            shelves.count = shelves.count.saturating_add_signed(added);

            while shelves.count > self.limits.total {
                let Some(oldest) = Self::oldest(&shelves.origins) else {
                    break;
                };
                if let Some(shelf) = shelves.origins.get_mut(&oldest) {
                    evicted.extend(shelf.pop_front().map(|idle| idle.connection));
                    if shelf.is_empty() {
                        shelves.origins.remove(&oldest);
                    }
                }
                shelves.count -= 1;
            }

            let sweep = !shelves.sweeping && Timeout::armed(self.limits.idle_timeout);
            if sweep {
                shelves.sweeping = true;
            }
            sweep
        };

        Self::discard(evicted);

        if sweep {
            self.sweep();
        }
    }

    /// Closes every idle connection.
    ///
    /// A sweeper already running keeps running (and stops once it finds the
    /// pool empty), so clearing never starts a second one.
    ///
    /// A shared HTTP/2 connection with requests still on it is let go of
    /// rather than closed; it closes once their handles are dropped.
    pub fn clear(&self) {
        let (origins, shared) = {
            let mut shelves = Lock::on(&self.shelves);
            shelves.count = 0;
            (std::mem::take(&mut shelves.origins), std::mem::take(&mut shelves.shared))
        };

        let unused = shared.into_values().filter(|shared| shared.lent == 0).map(|shared| shared.idle.connection);
        Self::discard(origins.into_values().flatten().map(|idle| idle.connection).chain(unused).collect());
    }

    /// Closes every connection that has been idle past
    /// [`PoolLimits::idle_timeout`] or can no longer carry a request, and
    /// says how many are left.
    pub fn prune(&self) -> usize {
        let now = Instant::now();
        let mut stale = Vec::new();

        let left = {
            let mut shelves = Lock::on(&self.shelves);
            let mut removed = 0;

            shelves.origins.retain(|_, shelf| {
                let before = shelf.len();
                let (fresh, old): (VecDeque<Idle>, VecDeque<Idle>) = std::mem::take(shelf).into_iter().partition(|idle| self.fresh(idle, now));
                *shelf = fresh;
                removed += before - shelf.len();
                stale.extend(old.into_iter().map(|idle| idle.connection));
                !shelf.is_empty()
            });

            shelves.count -= removed;

            // A shared connection is pruned once it cannot open a stream,
            // or nothing has been lent on it for the idle timeout; only
            // one nobody holds a handle on is closed.
            let pruned: Vec<String> = shelves.shared.iter().filter(|(_, shared)| !shared.idle.connection.reusable() || (shared.lent == 0 && !self.fresh(&shared.idle, now))).map(|(origin, _)| origin.clone()).collect();
            for origin in pruned {
                if let Some(shared) = shelves.shared.remove(&origin)
                    && shared.lent == 0
                {
                    stale.push(shared.idle.connection);
                }
            }

            shelves.count + shelves.shared.len()
        };

        Self::discard(stale);
        left
    }

    /// Whether an idle connection may still be handed out.
    fn fresh(&self, idle: &Idle, now: Instant) -> bool {
        let expired = Timeout::duration(self.limits.idle_timeout).is_some_and(|timeout| now.saturating_duration_since(idle.since) >= timeout);
        !expired && idle.connection.reusable()
    }

    /// The origin whose oldest idle connection has waited longest.
    fn oldest(origins: &HashMap<String, VecDeque<Idle>>) -> Option<String> {
        origins.iter().filter_map(|(origin, shelf)| shelf.front().map(|idle| (idle.since, origin))).min_by_key(|(since, _)| *since).map(|(_, origin)| origin.clone())
    }

    /// Starts a task that closes connections as they time out, until the
    /// pool is empty or gone.
    ///
    /// Without it a connection nobody asks for again would hold its socket
    /// until the pool was next used. The task holds the pool weakly, so it
    /// never keeps a dropped client's connections open. Outside a runtime
    /// nothing is started, and timed-out connections are closed when the
    /// pool is next used instead.
    fn sweep(self: &Arc<Self>) {
        let Some(period) = Timeout::duration(self.limits.idle_timeout) else {
            return;
        };

        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            Lock::on(&self.shelves).sweeping = false;
            return;
        };

        let pool: Weak<Self> = Arc::downgrade(self);
        // Half the timeout, so a connection outlives it by at most half again.
        let period = (period / 2).max(Duration::from_millis(10));

        runtime.spawn(async move {
            loop {
                tokio::time::sleep(period).await;

                let Some(pool) = pool.upgrade() else {
                    return;
                };

                if pool.prune() == 0 {
                    let mut shelves = Lock::on(&pool.shelves);
                    // A connection put back since the prune is swept by this
                    // task still; only an empty pool lets it go.
                    if shelves.count == 0 && shelves.shared.is_empty() {
                        shelves.sweeping = false;
                        return;
                    }
                }
            }
        });
    }
}

impl Drop for Pool {
    /// Closes every idle connection, as [`Pool::clear`] does.
    fn drop(&mut self) {
        self.clear();
    }
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("limits", &self.limits).field("idle", &self.idle()).finish()
    }
}
