//! Locking and deadlines.
//!
//! [`Lock`] treats a poisoned mutex as an ordinary one, and [`Timeout`] runs an
//! operation under a deadline, reporting [`Elapsed`] when it passes. [`Pace`]
//! holds a transfer to a minimum rate over the time spent waiting on it.
//! [`AbortOnDrop`] and [`SendOnDrop`] undo a step when the future that took it
//! is dropped. [`Counter`] is a shared 64-bit count that works on targets
//! without 64-bit atomics. Nothing
//! here knows what the deadline was for: a caller that wants its own error
//! converts, as [`Error`] does.
//!
//! [`Error`]: crate::errors::Error

use std::fmt;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

/// An operation did not finish within the seconds it was given.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Elapsed {
    /// The deadline that passed, in seconds.
    pub seconds: f64,
}

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nothing arrived within {}s", self.seconds)
    }
}

impl std::error::Error for Elapsed {}

/// Taking a mutex the way this crate takes one.
pub struct Lock;

impl Lock {
    /// Locks `mutex`, ignoring poisoning.
    ///
    /// A panic while another thread held the lock poisons it, and the state
    /// behind it may be halfway through an update. Every mutex in this crate
    /// guards a bounded cache — a cookie jar, an HSTS store, a connection
    /// tally — where a half-finished update costs at most one wrong entry, so
    /// refusing to lock afterwards would take down a connection over nothing.
    pub fn on<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The deadlines the [`Limits`] fields describe.
///
/// [`Limits`]: crate::types::Limits
pub struct Timeout;

impl Timeout {
    /// Whether a timeout in seconds asks for a deadline at all.
    ///
    /// Zero, negative and non-finite values all disable the timeout, which is
    /// what the [`Limits`] fields are documented to do.
    ///
    /// [`Limits`]: crate::types::Limits
    #[inline]
    pub fn armed(seconds: f64) -> bool {
        seconds.is_finite() && seconds > 0.0
    }

    /// A timeout in seconds as a [`Duration`], or `None` when it means "wait
    /// forever".
    ///
    /// Values [`Timeout::armed`] rejects yield `None`. A value too large for a
    /// [`Duration`] is capped at [`Duration::MAX`] rather than panicking — a
    /// deadline that far out and no deadline at all are the same thing to a
    /// connection.
    pub fn duration(seconds: f64) -> Option<Duration> {
        Self::armed(seconds).then(|| Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX))
    }

    /// When a timeout in seconds that starts now runs out, or `None` when it
    /// means "wait forever".
    ///
    /// As [`Timeout::duration`], a value too large for the clock gives a time
    /// decades away rather than overflowing it.
    pub fn deadline(seconds: f64) -> Option<tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        Self::duration(seconds).map(|wait| now.checked_add(wait).unwrap_or(now + Self::FOREVER))
    }

    /// A wait no connection outlives: 30 years, which every clock can add.
    pub const FOREVER: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);

    /// Runs an operation under a deadline.
    ///
    /// A `seconds` that [`Timeout::duration`] rejects means no deadline at all,
    /// and the operation is simply awaited. The operation is polled once before
    /// the timer is armed, so work that is already finished never pays for one.
    ///
    /// The operation is taken by value, so a caller whose operation is a large
    /// future — one whole message going out or coming in, rather than a single
    /// read — should hand over a `Pin<&mut _>` from [`std::pin::pin!`] instead.
    /// That leaves the state machine where the caller built it rather than
    /// copying it into this one, which for a message-sized future is kilobytes
    /// a message.
    ///
    /// # Errors
    ///
    /// Returns [`Elapsed`] when the deadline passes first.
    pub async fn within<T>(seconds: f64, operation: impl Future<Output = T>) -> Result<T, Elapsed> {
        if !Self::armed(seconds) {
            return Ok(operation.await);
        }

        let mut operation = std::pin::pin!(operation);

        if let Poll::Ready(value) = std::future::poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await {
            return Ok(value);
        }

        let wait = Self::duration(seconds).unwrap_or(Duration::MAX);

        tokio::time::timeout(wait, operation).await.map_err(|_| Elapsed { seconds })
    }
}

/// A minimum transfer rate, held over the time spent waiting for the transfer.
///
/// A transfer is allowed `grace` to begin with, and one more second for every
/// `rate` octets that have moved; it is overdue once the time spent waiting
/// exceeds that allowance. Only waiting counts: time the transfer spends
/// stopped by whoever is on this end — a reader that has not asked for more —
/// is not charged to the other.
///
/// This is the rule of Apache's `mod_reqtimeout` (`body=20,MinRate=500`): a
/// peer that keeps a transfer going by sending one octet just before each
/// read would time out never ends under a per-read deadline, and a deadline
/// on the whole transfer would cut off a large one sent at a good rate. A
/// floor on the rate catches the first and lets the second through.
///
/// It only does the accounting, against instants it is handed, so it can be
/// tested without a clock and used wherever a timer is at hand.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pace {
    /// Octets per second the transfer must keep up, once its grace is spent.
    rate: u64,
    /// What the transfer is allowed before it has moved anything.
    grace: Duration,
    /// Time spent waiting, not counting the wait under way.
    waited: Duration,
    /// When the wait under way began, if one is.
    since: Option<std::time::Instant>,
    /// Octets moved so far.
    moved: u64,
}

impl Pace {
    /// A floor of `rate` octets per second after `grace` seconds, or `None`
    /// when `rate` is zero, which asks for no floor.
    ///
    /// A `grace` that [`Timeout::duration`] rejects allows nothing to begin
    /// with: the rate holds from the start.
    pub fn new(rate: u64, grace: f64) -> Option<Self> {
        (rate > 0).then(|| Self { rate, grace: Timeout::duration(grace).unwrap_or(Duration::ZERO), waited: Duration::ZERO, since: None, moved: 0 })
    }

    /// The floor, in octets per second.
    pub fn rate(&self) -> u64 {
        self.rate
    }

    /// Octets moved so far.
    pub fn moved(&self) -> u64 {
        self.moved
    }

    /// How long the transfer may spend waiting in all, for what it has moved.
    pub fn allowance(&self) -> Duration {
        let earned = Duration::try_from_secs_f64(self.moved as f64 / self.rate as f64).unwrap_or(Duration::MAX);
        self.grace.saturating_add(earned)
    }

    /// Notes that the transfer is waiting from `now`, if it was not already,
    /// and returns when the wait becomes overdue.
    ///
    /// `None` when the deadline is too far off to name, which is as good as
    /// none.
    pub fn wait(&mut self, now: std::time::Instant) -> Option<std::time::Instant> {
        let since = *self.since.get_or_insert(now);
        since.checked_add(self.allowance().saturating_sub(self.waited))
    }

    /// Notes that `octets` arrived at `now`, ending any wait under way.
    pub fn arrived(&mut self, octets: u64, now: std::time::Instant) {
        if let Some(since) = self.since.take() {
            self.waited = self.waited.saturating_add(now.saturating_duration_since(since));
        }

        self.moved = self.moved.saturating_add(octets);
    }

    /// Whether the transfer, waiting at `now`, has used up its allowance.
    pub fn overdue(&self, now: std::time::Instant) -> bool {
        let waiting = self.since.map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        self.waited.saturating_add(waiting) > self.allowance()
    }
}

/// A spawned task that is aborted when this is dropped, unless it was
/// released first.
///
/// For work a future starts in a task of its own but only wants to outlive
/// the future once it has succeeded: a connection attempt that loses a race
/// is dropped, and the task behind it should stop with it rather than run on
/// to its own deadline.
#[derive(Debug)]
pub struct AbortOnDrop<T> {
    task: Option<tokio::task::JoinHandle<T>>,
}

impl<T> AbortOnDrop<T> {
    /// Takes charge of `task`.
    pub fn new(task: tokio::task::JoinHandle<T>) -> Self {
        Self { task: Some(task) }
    }

    /// Lets the task run on by itself.
    pub fn release(mut self) {
        // Dropping a handle detaches the task rather than aborting it.
        self.task = None;
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// A message sent on a channel when this is dropped, unless it was disarmed.
///
/// For a step that must be undone however the work around it ends — an
/// error, a panic, or its future being dropped at a deadline. A stream left
/// part way, for one, still has to be reset, or the peer waits on it and it
/// holds a slot for the life of the connection.
///
/// What is held is `M`, made into the channel's `T` by `make` only when it is
/// sent. A channel's message type is often a large enum, and this lives in
/// the future of whatever it guards, so it holds only the few octets that
/// differ (a stream identifier, say) rather than a whole `T`.
///
/// Dropping cannot await, so the message is queued if the channel has room
/// and handed to a task otherwise. With no runtime to hand it to, or once the
/// receiver has gone, the message is dropped: there is no one left to act on it.
#[derive(Debug)]
pub struct SendOnDrop<T: Send + 'static, M> {
    sender: tokio::sync::mpsc::Sender<T>,
    message: Option<M>,
    make: fn(M) -> T,
}

impl<T: Send + 'static, M> SendOnDrop<T, M> {
    /// Arms `make(message)` to be sent on `sender` when this is dropped.
    pub fn new(sender: tokio::sync::mpsc::Sender<T>, message: M, make: fn(M) -> T) -> Self {
        Self { sender, message: Some(message), make }
    }

    /// Sends `message` instead of the one armed, arming it if it was disarmed.
    pub fn replace(&mut self, message: M) {
        self.message = Some(message);
    }

    /// Sends nothing when this is dropped.
    pub fn disarm(&mut self) {
        self.message = None;
    }
}

impl<T: Send + 'static, M> Drop for SendOnDrop<T, M> {
    fn drop(&mut self) {
        let Some(message) = self.message.take() else {
            return;
        };

        let message = (self.make)(message);
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(message)) = self.sender.try_send(message)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let sender = self.sender.clone();
            runtime.spawn(async move {
                let _ = sender.send(message).await;
            });
        }
    }
}

/// A 64-bit count shared between threads.
///
/// Every operation is atomic on its own and orders nothing else: what it
/// guards is a number (octets released, the highest stream taken), never
/// other memory, which is what [`Ordering::Relaxed`] promises on a target
/// with 64-bit atomics.
///
/// Where the target has them (`cfg(target_has_atomic = "64")`: x86_64,
/// AArch64, and most 64-bit targets) this is an [`AtomicU64`]. Where it does
/// not (32-bit MIPS and PowerPC, among others) `AtomicU64` does not exist at
/// all, and the count is kept behind a [`Mutex`] instead; the operations mean
/// the same, they only cost a lock.
///
/// [`Ordering::Relaxed`]: std::sync::atomic::Ordering::Relaxed
/// [`AtomicU64`]: std::sync::atomic::AtomicU64
#[derive(Debug, Default)]
pub struct Counter {
    #[cfg(target_has_atomic = "64")]
    value: std::sync::atomic::AtomicU64,
    #[cfg(not(target_has_atomic = "64"))]
    value: Mutex<u64>,
}

impl Counter {
    /// A count starting at `value`.
    pub fn new(value: u64) -> Self {
        #[cfg(target_has_atomic = "64")]
        let value = std::sync::atomic::AtomicU64::new(value);
        #[cfg(not(target_has_atomic = "64"))]
        let value = Mutex::new(value);
        Self { value }
    }

    /// The current count.
    pub fn load(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        return self.value.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "64"))]
        return *Lock::on(&self.value);
    }

    /// Adds `amount`, wrapping on overflow as [`AtomicU64::fetch_add`] does,
    /// and returns the count before.
    ///
    /// [`AtomicU64::fetch_add`]: std::sync::atomic::AtomicU64::fetch_add
    pub fn add(&self, amount: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        return self.value.fetch_add(amount, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "64"))]
        {
            let mut value = Lock::on(&self.value);
            let before = *value;
            *value = before.wrapping_add(amount);
            before
        }
    }

    /// Takes `amount` off, stopping at zero, and returns the count before.
    pub fn sub(&self, amount: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            let mut current = self.value.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                match self.value.compare_exchange_weak(
                    current,
                    current.saturating_sub(amount),
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                ) {
                    Ok(before) => return before,
                    Err(actual) => current = actual,
                }
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let mut value = Lock::on(&self.value);
            let before = *value;
            *value = before.saturating_sub(amount);
            before
        }
    }

    /// Raises the count to `value` if it is lower, and returns the count
    /// before.
    pub fn raise(&self, value: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        return self.value.fetch_max(value, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "64"))]
        {
            let mut current = Lock::on(&self.value);
            let before = *current;
            *current = before.max(value);
            before
        }
    }

    /// Sets the count to `value` and returns the count before.
    pub fn swap(&self, value: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        return self.value.swap(value, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "64"))]
        return std::mem::replace(&mut *Lock::on(&self.value), value);
    }
}
