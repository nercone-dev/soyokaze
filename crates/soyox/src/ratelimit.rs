//! Limiting how often each client may make requests.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use crate::config::RateLimitSection;

/// One client's token bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenBucket {
    /// Tokens left, at most the burst.
    pub tokens: f64,
    /// When `tokens` was last brought up to date.
    pub updated: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub fn full(burst: f64, now: Instant) -> Self {
        Self { tokens: burst, updated: now }
    }

    /// Refills at `rate` per second up to `burst`, then takes one token if
    /// there is one. Returns whether there was.
    pub fn take(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(burst);
        self.updated = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether the bucket would be full by `now`, which makes it the same as
    /// one never made and so safe to forget.
    pub fn refilled(&self, rate: f64, burst: f64, now: Instant) -> bool {
        self.tokens + now.saturating_duration_since(self.updated).as_secs_f64() * rate >= burst
    }
}

/// One shard of a [`RateLimiter`]: the buckets, and their keys in the
/// order they were last used, so the least recently used is found without
/// a walk.
#[derive(Debug, Default)]
pub struct BucketTable {
    /// Each client's bucket and the stamp of its last use.
    pub buckets: HashMap<IpAddr, (TokenBucket, u64)>,
    /// Clients by the stamp of their last use, oldest first.
    pub recency: BTreeMap<u64, IpAddr>,
    /// The next stamp.
    pub clock: u64,
}

impl BucketTable {
    /// Takes a token from `key`'s bucket (made full if it is new), keeping
    /// at most `capacity` buckets by forgetting the least recently used.
    /// Each call is O(log n), whatever the table holds.
    pub fn take(&mut self, key: IpAddr, rate: f64, burst: f64, capacity: usize, now: Instant) -> bool {
        let stamp = self.clock;
        self.clock += 1;
        let (mut bucket, previous) = match self.buckets.remove(&key) {
            Some((bucket, previous)) => (bucket, Some(previous)),
            None => (TokenBucket::full(burst, now), None),
        };
        if let Some(previous) = previous {
            self.recency.remove(&previous);
        }
        while self.buckets.len() >= capacity.max(1) {
            let Some((_, oldest)) = self.recency.pop_first() else {
                break;
            };
            self.buckets.remove(&oldest);
        }
        let admitted = bucket.take(rate, burst, now);
        self.buckets.insert(key, (bucket, stamp));
        self.recency.insert(stamp, key);
        admitted
    }
}

/// Token buckets keyed by client address, in a bounded table.
///
/// The table is split into shards so that requests from different clients
/// rarely wait on one lock. A full shard forgets its least recently used
/// bucket, found through an ordered index rather than a walk, so the table
/// never grows past `max_clients` whatever addresses a peer sends from, and
/// a flood of new addresses costs each request O(log n). IPv6 clients are
/// keyed by their /64, which one subscriber usually holds whole.
#[derive(Debug)]
pub struct RateLimiter {
    /// Tokens per second.
    pub rate: f64,
    /// Bucket size.
    pub burst: f64,
    shards: Vec<Mutex<BucketTable>>,
    per_shard: usize,
}

impl RateLimiter {
    /// How many shards the table is split into.
    pub const SHARDS: usize = 16;

    /// The limiter a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for a rate that is not positive and finite, a burst
    /// of zero, or no room for clients.
    pub fn from_section(section: &RateLimitSection) -> Result<Self, String> {
        if !(section.rate.is_finite() && section.rate > 0.0) {
            return Err("rate must be a positive number of requests per second".into());
        }
        if section.burst == 0 {
            return Err("burst must be at least 1".into());
        }
        if section.max_clients == 0 {
            return Err("max_clients must be at least 1".into());
        }
        Ok(Self::new(section.rate, f64::from(section.burst), section.max_clients))
    }

    /// A limiter of `rate` per second and `burst` at once, remembering at
    /// most `max_clients` clients (rounded up to a multiple of
    /// [`RateLimiter::SHARDS`]).
    pub fn new(rate: f64, burst: f64, max_clients: usize) -> Self {
        let per_shard = max_clients.div_ceil(Self::SHARDS).max(1);
        Self { rate, burst, shards: (0..Self::SHARDS).map(|_| Mutex::new(BucketTable::default())).collect(), per_shard }
    }

    /// The key a client is counted under.
    pub fn key(address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => {
                    let segments = v6.segments();
                    IpAddr::V6(std::net::Ipv6Addr::new(segments[0], segments[1], segments[2], segments[3], 0, 0, 0, 0))
                }
            },
            v4 => v4,
        }
    }

    /// Whether a request from `address` may go ahead now; it takes a token
    /// if so. A client with no address (a Unix socket peer) shares one
    /// bucket, the unspecified address's.
    pub fn admit(&self, address: Option<IpAddr>, now: Instant) -> bool {
        let key = Self::key(address.unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)));
        let shard = match key {
            IpAddr::V4(v4) => u32::from(v4) as usize,
            IpAddr::V6(v6) => (u128::from(v6) >> 64) as usize ^ (u128::from(v6) >> 96) as usize,
        } % Self::SHARDS;
        let mut table = self.shards[shard].lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        table.take(key, self.rate, self.burst, self.per_shard, now)
    }

    /// Clients currently remembered.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner).buckets.len()).sum()
    }

    /// Whether no client is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Seconds until a client turned away would have a token again, rounded
    /// up, for `Retry-After` (RFC 9110 §10.2.3).
    pub fn retry_after(&self) -> u64 {
        (1.0 / self.rate).ceil().max(1.0) as u64
    }
}
