//! Connections kept open between requests, by origin.
//!
//! A [`Pool`] holds connections nobody is using, keyed by the origin they
//! were dialled for, so the next request to that origin can skip the TCP and
//! TLS (or QUIC) handshake. It knows nothing about how a connection was made
//! or what goes over it: it hands one out ([`Pool::take`]), takes one back
//! ([`Pool::put`]), and closes what has waited too long or would not fit.
//!
//! A connection is lent to one request at a time, HTTP/2 and HTTP/3 alike.
//! Several requests to one origin at once each get a connection of their
//! own; a caller that wants them multiplexed shares one connection itself
//! ([`AnyConnection::share`]).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::helpers::sync::{Lock, Timeout};
use crate::versions::connection::{AnyConnection, Connection};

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

/// What a [`Pool`] keeps behind its lock.
#[derive(Default)]
struct Shelves {
    origins: HashMap<String, VecDeque<Idle>>,
    count: usize,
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

    /// How many connections are idle in the pool.
    pub fn idle(&self) -> usize {
        Lock::on(&self.shelves).count
    }

    /// Takes the connection returned most recently for `origin`, if one is
    /// still usable.
    ///
    /// The newest is taken because it is the least likely to have been closed
    /// by the peer meanwhile. Each candidate is checked with
    /// [`AnyConnection::quiet`] before it is handed out, so one the server
    /// closed, or wrote something to while it sat idle, is not reused.
    /// Connections that timed out or fail the check are closed on the way.
    pub fn take(&self, origin: &str) -> Option<AnyConnection> {
        let mut stale = Vec::new();
        let now = Instant::now();

        let found = {
            let mut shelves = Lock::on(&self.shelves);
            let mut found = None;

            if let Some(shelf) = shelves.origins.get_mut(origin) {
                while let Some(mut idle) = shelf.pop_back() {
                    if self.fresh(&idle, now) && idle.connection.quiet() {
                        found = Some(idle.connection);
                        break;
                    }
                    stale.push(idle.connection);
                }
            }

            let taken = stale.len() + usize::from(found.is_some());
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
    pub fn put(self: &Arc<Self>, origin: &str, connection: AnyConnection) {
        if !self.enabled() || !connection.reusable() {
            Self::discard(vec![connection]);
            return;
        }

        let mut evicted = Vec::new();
        let sweep = {
            let mut guard = Lock::on(&self.shelves);
            let shelves = &mut *guard;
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
    pub fn clear(&self) {
        let origins = {
            let mut shelves = Lock::on(&self.shelves);
            shelves.count = 0;
            std::mem::take(&mut shelves.origins)
        };

        Self::discard(origins.into_values().flatten().map(|idle| idle.connection).collect());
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
            shelves.count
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
                    if shelves.count == 0 {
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
