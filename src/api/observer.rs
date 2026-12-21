//! What a server tells an observer about the connections and exchanges it
//! runs.
//!
//! An [`Observer`] is told when each connection opens and closes and when
//! each request starts and is answered, with what it takes to log, count or
//! trace them: the connection, the peer, the version, the method and target,
//! the status, the octets each way, how long it took and how it failed. It is
//! the hook a logging or metrics library is attached through; nothing here
//! logs anything itself.
//!
//! A server without one pays nothing for it: no clock is read and nothing is
//! allocated or counted. Events are delivered on the task that runs the
//! connection, in order, so an observer has to be quick — hand the event to a
//! channel or bump a counter, rather than write to a file in place.

use std::sync::Arc;

use crate::types::{ConnectionID, Method, StreamID, Version};
use crate::helpers::text::Text;

/// What happened; see [`ServerEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EventKind {
    /// A connection finished negotiating and was handed to the handler.
    ConnectionOpened = 1,
    /// The handler let go of a connection.
    ConnectionClosed = 2,
    /// A request arrived and is about to be handed to the handler.
    RequestStarted = 3,
    /// A request was answered, or failed to be.
    RequestFinished = 4,
}

/// One thing a server tells its [`Observer`].
///
/// Fields that do not apply to the [`EventKind`] are `None` or zero: a
/// connection event carries no method, and only
/// [`EventKind::RequestFinished`] a status.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerEvent {
    /// What happened.
    pub kind: EventKind,
    /// The connection it happened on.
    pub connection_id: ConnectionID,
    /// The peer's address, where the transport has one — after any PROXY
    /// protocol header replaced it.
    pub client: Option<std::net::SocketAddr>,
    /// The version the connection speaks.
    pub version: Version,
    /// The stream the request arrived on, for a request event over HTTP/2
    /// or HTTP/3.
    pub stream_id: Option<StreamID>,
    /// The request's method, for a request event.
    pub method: Option<Method>,
    /// The request's target as it was written, for a request event.
    pub target: Option<Text>,
    /// The final status sent, for [`EventKind::RequestFinished`]; `None`
    /// when none was, and for an exchange a WebSocket took over.
    pub status_code: Option<u16>,
    /// The octets of request body that arrived, as they arrived, for
    /// [`EventKind::RequestFinished`].
    pub request_bytes: u64,
    /// The octets of response body sent, coded as they were sent, for
    /// [`EventKind::RequestFinished`]; `None` when none was sent.
    pub response_bytes: Option<u64>,
    /// In seconds, how long the connection was open, for
    /// [`EventKind::ConnectionClosed`], or how long the exchange took, from
    /// its request arriving to its response being sent, for
    /// [`EventKind::RequestFinished`]. Zero otherwise.
    pub duration: f64,
    /// Why an exchange failed, for [`EventKind::RequestFinished`].
    pub error: Option<String>,
}

/// What a server tells of the connections and exchanges it runs; see the
/// [module documentation](self).
///
/// Any `Fn(&ServerEvent) + Send + Sync` is an observer.
pub trait Observer: Send + Sync + 'static {
    /// Takes one event. Called on the connection's own task, so it should
    /// return quickly.
    fn on_event(&self, event: &ServerEvent);
}

impl<F> Observer for F
where
    F: Fn(&ServerEvent) + Send + Sync + 'static,
{
    fn on_event(&self, event: &ServerEvent) {
        self(event);
    }
}

/// The observer of the connection a task runs, and what every event on it
/// shares.
///
/// Kept as a tokio task-local around each connection, like
/// [`Shutdown`](crate::api::server::Shutdown), and set only when the server
/// has an observer: [`Observation::current`] is `None` otherwise, which is
/// all a server without one ever pays.
#[derive(Clone)]
pub struct Observation {
    /// Who is told.
    pub observer: Arc<dyn Observer>,
    /// The connection the events are on.
    pub connection_id: ConnectionID,
    /// The peer's address.
    pub client: Option<std::net::SocketAddr>,
    /// The connection's version.
    pub version: Version,
}

impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation").field("connection_id", &self.connection_id).field("client", &self.client).field("version", &self.version).finish_non_exhaustive()
    }
}

impl Observation {
    /// Where a connection task's observation is kept.
    pub fn key() -> &'static tokio::task::LocalKey<Observation> {
        tokio::task_local! {
            static OBSERVATION: Observation;
        }

        &OBSERVATION
    }

    /// The observation of the connection this task runs, if the server has
    /// an observer.
    pub fn current() -> Option<Self> {
        Self::key().try_with(Clone::clone).ok()
    }

    /// Runs `work` with `observation`, if there is one, as its
    /// [`Observation::current`].
    pub async fn scope<F: std::future::Future>(observation: Option<Self>, work: F) -> F::Output {
        match observation {
            Some(observation) => Self::key().scope(observation, work).await,
            None => work.await,
        }
    }

    /// Runs one connection's `work` under `observer`: tells it the
    /// connection opened, runs `work` with this as its
    /// [`Observation::current`], and tells it the connection closed.
    ///
    /// The close is told exactly once however `work` ends: when it
    /// returns, and also when the future this returns is dropped before
    /// then — a connection aborted at the end of a shutdown's grace
    /// period — or `work` panics. See [`ObservedConnection`].
    pub async fn watch<F: std::future::Future<Output = ()>>(observer: Arc<dyn Observer>, connection_id: ConnectionID, client: Option<std::net::SocketAddr>, version: Version, work: F) {
        let observation = Self { observer, connection_id, client, version };
        let connection = ObservedConnection::open(observation.clone());

        Self::key().scope(observation, work).await;
        connection.close();
    }

    /// An event of `kind` on this connection, with nothing else set.
    pub fn event(&self, kind: EventKind) -> ServerEvent {
        ServerEvent {
            kind,
            connection_id: self.connection_id.clone(),
            client: self.client,
            version: self.version,
            stream_id: None,
            method: None,
            target: None,
            status_code: None,
            request_bytes: 0,
            response_bytes: None,
            duration: 0.0,
            error: None,
        }
    }

    /// Tells the observer of `event`.
    pub fn emit(&self, event: ServerEvent) {
        self.observer.on_event(&event);
    }
}

/// One connection as its observer sees it: [`EventKind::ConnectionOpened`]
/// is told when this is made, and [`EventKind::ConnectionClosed`], with how
/// long the connection was open, when it is closed or dropped — the one
/// happens once, so the close is told once.
///
/// Telling the close from `Drop` is what makes every opened connection end
/// in a closed one: a task aborted while it awaits, or one whose handler
/// panicked, never reaches code after its last `.await`.
#[derive(Debug)]
pub struct ObservedConnection {
    observation: Observation,
    opened: std::time::Instant,
}

impl ObservedConnection {
    /// Tells `observation`'s observer the connection opened, and starts
    /// timing it.
    pub fn open(observation: Observation) -> Self {
        observation.emit(observation.event(EventKind::ConnectionOpened));
        Self { observation, opened: std::time::Instant::now() }
    }

    /// Tells the observer the connection closed; the same as dropping
    /// this, said out loud.
    pub fn close(self) {
        drop(self);
    }
}

impl Drop for ObservedConnection {
    fn drop(&mut self) {
        let mut closed = self.observation.event(EventKind::ConnectionClosed);
        closed.duration = self.opened.elapsed().as_secs_f64();

        // A drop may run while the task is already unwinding from a
        // handler's panic, where a second panic from the observer would
        // abort the process; it is contained here and costs the event alone.
        let observation = &self.observation;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observation.emit(closed)));
    }
}
