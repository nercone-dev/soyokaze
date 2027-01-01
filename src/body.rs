//! Bodies that arrive a piece at a time.
//!
//! A connection that receives a message hands it over as soon as its field
//! section has arrived, and the body follows through an [`IncomingBody`]: the
//! connection pushes each piece into the [`BodyFeed`] it kept, and whoever
//! holds the message takes the pieces out as it reads them.
//!
//! What the reader has taken is what the connection may ask the peer for
//! again — HTTP/2 and HTTP/3 return flow control credit only for octets that
//! have left the queue — so a reader that stops reading stops the peer, rather
//! than the connection holding everything the peer cares to send. A reader
//! that drops the body tells the connection the same way, so the stream can be
//! stopped instead of drained into nowhere.
//!
//! The two halves meet through a [`BodySignal`], one per connection: a reader
//! that frees room or lets go marks its stream there and wakes the
//! connection, which then looks at only the streams marked rather than at
//! every stream it carries.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::codecs::compression::{Compression, Decoder};
use crate::errors::Error;
use crate::helpers::sync::{Counter, Lock, Pace};
use crate::types::{Headers, StreamID};

/// A body being collected. Keep the first piece intact, then join as
/// pieces arrive so even very small fragments cost no metadata per piece.
#[derive(Default)]
pub(crate) enum Gathered {
    #[default]
    Empty,
    One(Bytes),
    Joined(BytesMut),
}

impl Gathered {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(first) => first.len(),
            Self::Joined(data) => data.len(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub(crate) fn push(&mut self, piece: Bytes) {
        if piece.is_empty() {
            return;
        }
        match self {
            Self::Empty => *self = Self::One(piece),
            Self::One(first) => {
                let mut joined = BytesMut::with_capacity(first.len() + piece.len());
                joined.extend_from_slice(first);
                joined.extend_from_slice(&piece);
                *self = Self::Joined(joined);
            }
            Self::Joined(joined) => joined.extend_from_slice(&piece),
        }
    }

    pub(crate) fn finish(self) -> Bytes {
        match self {
            Self::Empty => Bytes::new(),
            Self::One(first) => first,
            Self::Joined(data) => data.freeze(),
        }
    }
}

/// How the readers of one connection's bodies wake the connection.
///
/// A reader marks its stream when it takes octets out of a queue that was
/// holding some, and when it drops its body; the connection takes the marked
/// streams with [`BodySignal::take`] and acts on each.
#[derive(Debug, Default)]
pub struct BodySignal {
    marked: Mutex<Vec<StreamID>>,
    single: bool,
    // A reader can outlive the stream which handed it the body.
    queued: Option<Counter>,
    notify: tokio::sync::Notify,
}

impl BodySignal {
    /// A signal with nothing marked.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    // HTTP/1 waits on only one body at a time. It can consume the
    // notification without accumulating stream IDs across requests.
    pub(crate) fn single() -> Arc<Self> {
        Arc::new(Self { single: true, ..Self::default() })
    }

    #[cfg(feature = "http3")]
    pub(crate) fn counted() -> Arc<Self> {
        Arc::new(Self { queued: Some(Counter::default()), ..Self::default() })
    }

    #[cfg(feature = "http3")]
    pub(crate) fn queued(&self) -> u64 {
        self.queued.as_ref().map_or(0, Counter::load)
    }

    /// Marks a stream as needing the connection's attention, and wakes it.
    pub fn mark(&self, stream_id: StreamID) {
        if !self.single {
            Lock::on(&self.marked).push(stream_id);
        }
        self.notify.notify_one();
    }

    /// Moves every marked stream into `streams`, leaving nothing marked.
    ///
    /// A stream marked more than once appears more than once; acting on one
    /// twice has to be harmless, and is cheaper than keeping the list unique.
    pub fn take(&self, streams: &mut Vec<StreamID>) {
        streams.clear();
        std::mem::swap(&mut *Lock::on(&self.marked), streams);
    }

    /// Waits until something is marked.
    ///
    /// A mark made while nothing was waiting is remembered, so a connection
    /// that checks [`BodySignal::take`] and then waits misses nothing.
    pub async fn marked(&self) {
        self.notify.notified().await;
    }
}

/// How a body being received has ended, once it has.
#[derive(Debug)]
enum Ending {
    /// Still arriving.
    Open,
    /// Every piece has been pushed, followed by the trailer section if there
    /// was one.
    Finished(Option<Headers>),
    /// The body will not complete; the error is handed to the reader once.
    Failed(Option<Error>),
}

/// Small pieces must be copied out of the transport buffer anyway. Pack
/// adjacent copies together so a byte at a time costs a length per piece
/// instead of a separate allocation and queue entry. The first length is
/// kept outside the buffer so a lone piece can be frozen as is.
#[derive(Debug)]
enum Queued {
    Whole(Bytes),
    Small { first: usize, data: BytesMut },
}

impl Queued {
    fn push_small(queue: &mut VecDeque<Self>, piece: &[u8]) {
        let len = piece.len();
        if let Some(Self::Small { data, .. }) = queue.back_mut()
            && data.len() + 2 + len <= BodyFeed::COPY_BELOW
        {
            const { assert!(BodyFeed::COPY_BELOW <= u16::MAX as usize) }
            data.put_u16(len as u16);
            data.extend_from_slice(piece);
        } else {
            queue.push_back(Self::Small { first: len, data: BytesMut::from(piece) });
        }
    }

    fn pop(queue: &mut VecDeque<Self>) -> Option<Bytes> {
        if let Self::Small { first, data } = queue.front_mut()?
            && *first < data.len()
        {
            let piece = data.split_to(*first).freeze();
            *first = usize::from(data.get_u16());
            return Some(piece);
        }
        match queue.pop_front()? {
            Self::Whole(piece) => Some(piece),
            Self::Small { data, .. } => Some(data.freeze()),
        }
    }
}

/// What the two halves of one body share.
#[derive(Debug)]
struct State {
    pieces: VecDeque<Queued>,
    /// Octets pushed and not yet taken by the reader.
    queued: u64,
    /// Octets taken by the reader and not yet reported to the connection.
    taken: u64,
    ending: Ending,
    waker: Option<Waker>,
    /// The reader has let go of the body.
    abandoned: bool,
    /// The reader has asked for a piece at least once.
    demanded: bool,
    /// Octets pushed in all.
    received: u64,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    signal: Arc<BodySignal>,
    stream_id: StreamID,
    /// Woken the first time the reader asks for a piece.
    demand: tokio::sync::Notify,
}

/// A view of one body being received that outlives the body itself: whether
/// its reader has started reading, and how many octets have arrived.
///
/// What a server needs to answer `Expect: 100-continue` only once a handler
/// actually reads the body (RFC 9110 §10.1.1), and to tell how much of one
/// arrived. Cheap to clone; holding one keeps nothing of the body's pieces
/// alive past their being read.
#[derive(Debug, Clone)]
pub struct BodyProgress {
    shared: Arc<Shared>,
}

impl BodyProgress {
    /// Whether the reader has asked for a piece.
    pub fn demanded(&self) -> bool {
        Lock::on(&self.shared.state).demanded
    }

    /// Waits until the reader asks for a piece; at once if it already has.
    ///
    /// A reader that lets go without asking never ends the wait.
    pub async fn wait_demand(&self) {
        loop {
            let notified = self.shared.demand.notified();
            if self.demanded() {
                return;
            }
            notified.await;
        }
    }

    /// The octets of the body that have arrived so far, as they arrived:
    /// before any decoding, whether or not they were read.
    pub fn received(&self) -> u64 {
        Lock::on(&self.shared.state).received
    }
}

/// The connection's half of a body being received.
///
/// Every piece of the body is pushed here, and the body ended with
/// [`BodyFeed::finish`] or [`BodyFeed::fail`]. A feed dropped before either
/// fails the body with [`Error::Closed`], so a reader is never left waiting on
/// a connection that has gone.
#[derive(Debug)]
pub struct BodyFeed {
    shared: Arc<Shared>,
}

impl BodyFeed {
    /// A new body for `stream_id`, as the connection's half and the reader's.
    pub fn channel(stream_id: StreamID, signal: Arc<BodySignal>, length: Option<u64>) -> (Self, IncomingBody) {
        let state = State { pieces: VecDeque::new(), queued: 0, taken: 0, ending: Ending::Open, waker: None, abandoned: false, demanded: false, received: 0 };
        let shared = Arc::new(Shared { state: Mutex::new(state), signal, stream_id, demand: tokio::sync::Notify::new() });

        (Self { shared: shared.clone() }, IncomingBody { shared, length, over: false, keep_alive: None, decoding: None, pacing: None, deadline: None })
    }

    /// The stream the body arrives on.
    pub fn stream_id(&self) -> StreamID {
        self.shared.stream_id
    }

    /// Pieces shorter than this are copied out of whatever they were cut
    /// from before they are queued; see [`BodyFeed::push`].
    pub const COPY_BELOW: usize = 4096;

    /// Adds one piece to the end of the body, and says whether it was kept.
    ///
    /// A piece pushed after the reader let go, or after the body ended, is
    /// dropped at once: nobody will read it, and holding it would only count
    /// against the connection. An empty piece is kept trivially.
    ///
    /// A piece is usually a slice of a connection's read buffer, and holds
    /// that whole buffer for as long as it is queued. Queued octets are what
    /// a connection counts against its limits, so a peer sending a few
    /// octets on each of many streams would otherwise pin a buffer per
    /// stream while being charged a few octets: a piece shorter than
    /// [`BodyFeed::COPY_BELOW`] is copied, which costs little at that size
    /// and lets the buffer go.
    pub fn push(&self, data: Bytes) -> bool {
        if data.is_empty() {
            return true;
        }

        let mut state = Lock::on(&self.shared.state);
        if state.abandoned || !matches!(state.ending, Ending::Open) {
            return false;
        }

        let length = data.len() as u64;
        if data.len() < Self::COPY_BELOW {
            Queued::push_small(&mut state.pieces, &data);
        } else {
            state.pieces.push_back(Queued::Whole(data));
        }
        state.queued += length;
        state.received += length;
        if let Some(queued) = &self.shared.signal.queued {
            queued.add(length);
        }
        Self::wake(state);
        true
    }

    /// Ends the body, with the trailer section that followed it if any.
    pub fn finish(&self, trailers: Option<Headers>) {
        let mut state = Lock::on(&self.shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Finished(trailers);
            Self::wake(state);
        }
    }

    /// Ends the body short: the reader gets `error` once it has taken what
    /// arrived before it.
    pub fn fail(&self, error: Error) {
        let mut state = Lock::on(&self.shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Failed(Some(error));
            Self::wake(state);
        }
    }

    /// Octets pushed that the reader has not taken yet.
    pub fn queued(&self) -> u64 {
        Lock::on(&self.shared.state).queued
    }

    /// Octets the reader has taken since the last call, which is the credit
    /// the connection may give back to the peer.
    pub fn take_consumed(&self) -> u64 {
        std::mem::take(&mut Lock::on(&self.shared.state).taken)
    }

    // Read both counters under one lock when retiring a stream. A read
    // between two separate snapshots could count the same octets twice
    // and return credit belonging to a different HTTP/2 stream.
    pub(crate) fn take_counted(&self) -> u64 {
        let mut state = Lock::on(&self.shared.state);
        state.queued + std::mem::take(&mut state.taken)
    }

    /// Whether the reader has let go of the body.
    pub fn abandoned(&self) -> bool {
        Lock::on(&self.shared.state).abandoned
    }

    /// What the reader has done with the body so far; see [`BodyProgress`].
    pub fn progress(&self) -> BodyProgress {
        BodyProgress { shared: self.shared.clone() }
    }

    /// Whether the body has ended, whole or short.
    pub fn ended(&self) -> bool {
        !matches!(Lock::on(&self.shared.state).ending, Ending::Open)
    }

    fn wake(mut state: std::sync::MutexGuard<'_, State>) {
        // A waker may run code which queries the same feed.
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for BodyFeed {
    fn drop(&mut self) {
        self.fail(Error::Closed);
    }
}

/// Something a body keeps alive for as long as it is being read: the
/// connection it arrives over, where that connection would otherwise go away
/// with its last handle.
#[derive(Clone)]
pub struct KeepAlive(pub Arc<dyn std::any::Any + Send + Sync>);

impl std::fmt::Debug for KeepAlive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeepAlive")
    }
}

/// The reader's half of a body being received.
///
/// Read with [`IncomingBody::next`] (or [`IncomingBody::poll_next`]) until it
/// returns `None`; the trailer section, if one came, is then available from
/// [`IncomingBody::trailers`]. Dropping it before the end tells the connection
/// that nobody will read the rest.
///
/// A body that arrives in a content coding can be decoded on the way with
/// [`IncomingBody::decode`]; its pieces are then the decoded octets. A body
/// can be held to a minimum rate of arrival with [`IncomingBody::pace`].
#[derive(Debug)]
pub struct IncomingBody {
    shared: Arc<Shared>,
    length: Option<u64>,
    /// The reader already saw EOF or its one terminal error.
    over: bool,
    keep_alive: Option<KeepAlive>,
    decoding: Option<Box<Decoding>>,
    pacing: Option<Box<Pacing>>,
    deadline: Option<Box<Deadline>>,
}

/// The moment by which an [`IncomingBody`] must have been read, and the
/// timer that ends a wait running past it.
#[derive(Debug)]
struct Deadline {
    at: std::time::Instant,
    /// Armed while the reader waits.
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl Deadline {
    /// `Ready` with the error to hand the reader once the deadline has
    /// passed, ending the body short as [`Pacing::poll`] does; `Pending`
    /// while there is time left, with the timer armed to wake the reader
    /// when there is not.
    fn poll(&mut self, shared: &Shared, context: &mut Context<'_>) -> Poll<Error> {
        let now = tokio::time::Instant::now().into_std();
        if now < self.at {
            // Without a runtime there is no timer to arm; the deadline is
            // then checked whenever the reader is woken.
            if tokio::runtime::Handle::try_current().is_err() {
                return Poll::Pending;
            }

            let at = tokio::time::Instant::from_std(self.at);
            let timer = self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            if timer.as_mut().poll(context).is_pending() {
                return Poll::Pending;
            }
        }

        self.timer = None;

        let mut state = Lock::on(&shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Failed(None);
        }
        drop(state);
        IncomingBody::let_go(shared);

        Poll::Ready(Error::Timeout("the body was not read in full before its deadline".into()))
    }
}

/// The minimum rate an [`IncomingBody`] is held to, and the timer that ends
/// a wait once it is overdue.
#[derive(Debug)]
struct Pacing {
    pace: Pace,
    /// Armed while the reader waits; made on the first wait and reset after.
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl Pacing {
    /// Polls for the next piece as it arrived, holding the wait for it to
    /// the pace.
    ///
    /// A wait that runs past its allowance ends the body short with
    /// [`Error::Timeout`]: the reader is told once, and the connection is
    /// told nobody will read the rest, as a dropped body would tell it.
    fn poll(&mut self, shared: &Shared, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        let polled = IncomingBody::poll_arrived(shared, context);
        // The runtime's clock, which the timer below keeps too; outside a
        // runtime it is the system's.
        let now = tokio::time::Instant::now().into_std();

        match &polled {
            Poll::Ready(Some(Ok(piece))) => {
                self.pace.arrived(piece.len() as u64, now);
                return polled;
            }
            Poll::Ready(_) => {
                self.timer = None;
                return polled;
            }
            Poll::Pending => {}
        }

        let deadline = self.pace.wait(now);

        if !self.pace.overdue(now) {
            // Without a runtime there is no timer to arm; the pace is then
            // checked whenever the reader is woken, which is still a bound.
            let Some(deadline) = deadline.filter(|_| tokio::runtime::Handle::try_current().is_ok()) else {
                return Poll::Pending;
            };

            let deadline = tokio::time::Instant::from_std(deadline);
            let timer = self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
            if timer.deadline() != deadline {
                timer.as_mut().reset(deadline);
            }

            if timer.as_mut().poll(context).is_pending() {
                return Poll::Pending;
            }
        }

        self.timer = None;
        let reason = format!(
            "the body arrived slower than {} octets a second ({} octets in {:.1} seconds of waiting)",
            self.pace.rate(),
            self.pace.moved(),
            self.pace.allowance().as_secs_f64()
        );

        let mut state = Lock::on(&shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Failed(None);
        }
        drop(state);
        IncomingBody::let_go(shared);

        Poll::Ready(Some(Err(Error::Timeout(reason))))
    }
}

/// A content coding being undone as an [`IncomingBody`] is read.
#[derive(Debug)]
struct Decoding {
    decoder: Decoder,
    /// What of the last coded piece the decoder has not taken yet.
    input: Bytes,
    /// The most decoded octets handed over as one piece.
    piece: usize,
    /// Where each piece is decoded into before it is copied out at its own
    /// size, so a piece that decodes small does not hold `piece` octets.
    /// Made `piece` long once, on the first coded octets, and reused.
    scratch: Vec<u8>,
    /// The last call filled its room, so the decoder may hold more output.
    full: bool,
    /// Whether any coded octets arrived at all.
    fed: bool,
}

impl IncomingBody {
    /// Decodes the body from `coding` as it is read, holding the decoded body
    /// to `max` octets and handing it over in pieces of at most `piece`.
    ///
    /// The declared length, which counts the coded octets, no longer applies
    /// and is dropped. A body that will not decode, or that decodes past
    /// `max`, fails as it is read, with [`Error::Protocol`] or
    /// [`Error::Limit`], and the rest of it is let go of as though the body
    /// had been dropped; a body cut off part way fails at its end. A body
    /// that ends without a single octet is empty, coded or not, as one held
    /// in memory would be.
    ///
    /// # Errors
    ///
    /// As [`Decoder::new`], and [`Error::Protocol`] when the body is already
    /// being decoded: a body coded twice says so in its field, and is left
    /// as it arrived.
    pub fn decode(&mut self, coding: Compression, max: u64, piece: usize) -> Result<(), Error> {
        if self.decoding.is_some() {
            return Err(Error::Protocol("the body is already being decoded".into()));
        }

        // Decoding needs at most one byte beyond the limit to detect an
        // overrun. Even an unlimited piece must use bounded scratch space.
        let room = usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX);
        let piece = piece.clamp(1, crate::types::BodyReader::CHUNK_SIZE).min(room);
        let decoder = Decoder::new(coding, max)?;
        self.decoding = Some(Box::new(Decoding { decoder, input: Bytes::new(), piece, scratch: Vec::new(), full: false, fed: false }));
        self.length = None;
        Ok(())
    }

    /// Holds the body to a minimum rate of arrival: `pace`, or none at all
    /// when it is `None`.
    ///
    /// Only the time the reader spends waiting for the next piece counts, so
    /// a reader that is slow to ask is never blamed on the peer. A body that
    /// falls behind ends short with [`Error::Timeout`] and is let go of as
    /// though it had been dropped; the connection decides what that costs
    /// (an HTTP/1.x connection is closed, since the rest of the body cannot
    /// be read past at the pace it arrives; an HTTP/2 or HTTP/3 stream is
    /// stopped).
    pub fn pace(&mut self, pace: Option<Pace>) {
        self.pacing = pace.map(|pace| Box::new(Pacing { pace, timer: None }));
    }

    /// Holds the body to a deadline: by `at` it must have been read in full,
    /// or with `None`, it has no deadline.
    ///
    /// A read made once `at` has passed, or a wait that runs past it, ends
    /// the body short with [`Error::Timeout`], and the rest is let go of as
    /// though the body had been dropped. This is how a client holds a whole
    /// exchange, body included, to one total timeout.
    pub fn deadline(&mut self, at: Option<std::time::Instant>) {
        self.deadline = at.map(|at| Box::new(Deadline { at, timer: None }));
    }

    /// The content coding the body is being decoded from, if it is.
    pub fn decoding(&self) -> Option<Compression> {
        self.decoding.as_ref().map(|decoding| decoding.decoder.coding())
    }

    /// Keeps `keep_alive` alive until the body is dropped, so the connection
    /// the body arrives over outlives every other handle on it for as long
    /// as the body is being read.
    pub fn keep(&mut self, keep_alive: KeepAlive) {
        self.keep_alive = Some(keep_alive);
    }

    /// The body's length, when the peer declared one.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// The stream the body arrives on.
    pub fn stream_id(&self) -> StreamID {
        self.shared.stream_id
    }

    /// Collects the remaining body. A complete, uncoded queue can be
    /// detached under one lock and joined at its exact size. Only use
    /// bytes already received for that allocation, never Content-Length.
    ///
    /// The octets are put in `collected`, after what it already holds, so a
    /// caller that is cancelled still has them and can call again. Once this
    /// has returned, the reader is to be dropped.
    pub(crate) async fn gather(&mut self, collected: &mut Gathered, max: u64) -> Result<Option<Headers>, Error> {
        if collected.is_empty()
            && !self.over
            && self.decoding.is_none()
            && self.deadline.is_none()
            && let Some((mut pieces, length)) = self.finished_queue()
        {
            if length > max {
                return Err(Error::Limit(format!("body exceeds {max} octets")));
            }
            let first = Queued::pop(&mut pieces).unwrap_or_default();
            let data = if pieces.is_empty() {
                first
            } else {
                let size = usize::try_from(length).map_err(|_| Error::Limit("body does not fit in memory".into()))?;
                let mut joined = BytesMut::with_capacity(size);
                joined.extend_from_slice(&first);
                while let Some(piece) = Queued::pop(&mut pieces) {
                    joined.extend_from_slice(&piece);
                }
                joined.freeze()
            };
            collected.push(data);
            return Ok(self.trailers());
        }

        // A cancelled call may have been allowed more than this one is.
        if collected.len() as u64 > max {
            return Err(Error::Limit(format!("body exceeds {max} octets")));
        }

        while let Some(piece) = self.next().await {
            let piece = piece?;
            if piece.len() as u64 > max.saturating_sub(collected.len() as u64) {
                return Err(Error::Limit(format!("body exceeds {max} octets")));
            }
            collected.push(piece);
        }
        Ok(self.trailers())
    }

    // The caller of gather drops the reader once it has returned. Its usual
    // let_go path returns credit for the entire detached queue once.
    fn finished_queue(&mut self) -> Option<(VecDeque<Queued>, u64)> {
        let mut state = Lock::on(&self.shared.state);
        if !matches!(state.ending, Ending::Finished(_)) {
            return None;
        }
        let first_demand = !std::mem::replace(&mut state.demanded, true);
        let queue = (std::mem::take(&mut state.pieces), state.queued);
        drop(state);
        if first_demand {
            self.shared.demand.notify_waiters();
        }
        Some(queue)
    }

    /// Takes the next piece, waiting for one to arrive.
    ///
    /// `None` once the body has ended whole. A body that ended short returns
    /// its error once, and `None` after that.
    pub async fn next(&mut self) -> Option<Result<Bytes, Error>> {
        std::future::poll_fn(|context| self.poll_next(context)).await
    }

    /// [`IncomingBody::next`], as a poll.
    pub fn poll_next(&mut self, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        if self.over {
            return Poll::Ready(None);
        }

        // A decoder can produce many pieces without reading from the
        // transport again. The total deadline applies to those pieces too.
        let result = if let Some(deadline) = &mut self.deadline
            && let Poll::Ready(error) = deadline.poll(&self.shared, context)
        {
            Poll::Ready(Some(Err(error)))
        } else {
            self.poll_content(context)
        };
        if matches!(result, Poll::Ready(None | Some(Err(_)))) {
            self.over = true;
            self.deadline = None;
            self.pacing = None;
            if let Some(decoding) = &mut self.decoding {
                decoding.input = Bytes::new();
                decoding.scratch = Vec::new();
            }
        }
        result
    }

    fn poll_content(&mut self, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        let Some(decoding) = &mut self.decoding else {
            return Self::poll_piece(&self.shared, &mut self.pacing, context);
        };

        loop {
            if !decoding.input.is_empty() || decoding.full {
                if decoding.scratch.len() != decoding.piece {
                    decoding.scratch = vec![0; decoding.piece];
                }

                let (used, written) = match decoding.decoder.decode(&decoding.input, &mut decoding.scratch) {
                    Ok(progress) => progress,
                    Err(error) => {
                        Self::let_go(&self.shared);
                        return Poll::Ready(Some(Err(error.into())));
                    }
                };

                decoding.input = decoding.input.slice(used..);
                decoding.full = written == decoding.piece;

                if written > 0 {
                    return Poll::Ready(Some(Ok(Bytes::copy_from_slice(&decoding.scratch[..written]))));
                }
            }

            match Self::poll_piece(&self.shared, &mut self.pacing, context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(piece))) => {
                    decoding.fed = true;
                    decoding.input = piece;
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(None) => {
                    // Nothing arrived: an empty body, which no coding was
                    // applied to — what a body held in memory is taken for.
                    if !decoding.fed {
                        return Poll::Ready(None);
                    }

                    return match decoding.decoder.finish() {
                        Ok(()) => Poll::Ready(None),
                        Err(error) => Poll::Ready(Some(Err(error.into()))),
                    };
                }
            }
        }
    }

    /// Tells the connection that nobody will read the rest of the body, as
    /// dropping the reader's half does, so it stops holding or asking for it.
    fn let_go(shared: &Shared) {
        let mut state = Lock::on(&shared.state);
        if state.abandoned {
            return;
        }
        state.abandoned = true;
        let pieces = std::mem::take(&mut state.pieces);
        let waker = state.waker.take();
        if let Some(queued) = &shared.signal.queued {
            queued.sub(state.queued);
        }
        state.taken += std::mem::take(&mut state.queued);
        drop(state);

        shared.signal.mark(shared.stream_id);
        drop(waker);
        drop(pieces);
    }

    /// Takes the next piece as it arrived from the connection, before any
    /// decoding, held to the pace if there is one.
    fn poll_piece(shared: &Shared, pacing: &mut Option<Box<Pacing>>, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        match pacing {
            Some(pacing) => pacing.poll(shared, context),
            None => Self::poll_arrived(shared, context),
        }
    }

    /// Takes the next piece as it arrived from the connection, before any
    /// decoding.
    fn poll_arrived(shared: &Shared, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        let mut state = Lock::on(&shared.state);

        let first_demand = !std::mem::replace(&mut state.demanded, true);
        let mut mark = false;
        let mut previous = None;
        let result = if let Some(piece) = Queued::pop(&mut state.pieces) {
            let length = piece.len() as u64;
            state.queued -= length;
            if let Some(queued) = &shared.signal.queued {
                queued.sub(length);
            }

            // Only the first take since the connection last looked needs
            // to wake it. The next look counts every subsequent take too.
            mark = state.taken == 0;
            state.taken += length;
            Poll::Ready(Some(Ok(piece)))
        } else {
            match &mut state.ending {
                Ending::Open => {
                    previous = state.waker.replace(context.waker().clone());
                    Poll::Pending
                }
                Ending::Finished(_) => Poll::Ready(None),
                Ending::Failed(error) => Poll::Ready(error.take().map(Err)),
            }
        };
        drop(state);
        drop(previous);

        if first_demand {
            shared.demand.notify_waiters();
        }
        if mark {
            shared.signal.mark(shared.stream_id);
        }
        result
    }

    /// What the reader has done with the body so far; see [`BodyProgress`].
    pub fn progress(&self) -> BodyProgress {
        BodyProgress { shared: self.shared.clone() }
    }

    /// The trailer section, once the body has ended whole and one came.
    pub fn trailers(&self) -> Option<Headers> {
        match &Lock::on(&self.shared.state).ending {
            Ending::Finished(trailers) => trailers.clone(),
            _ => None,
        }
    }

    /// Whether the body has ended and every piece has been taken.
    ///
    /// A body being decoded is done once the reader has been told how it
    /// ended, since the decoder may still hold octets after the last piece
    /// arrived.
    pub fn is_done(&self) -> bool {
        if self.over || self.decoding.is_some() {
            return self.over;
        }

        let state = Lock::on(&self.shared.state);
        state.pieces.is_empty() && !matches!(state.ending, Ending::Open)
    }
}

impl Drop for IncomingBody {
    fn drop(&mut self) {
        Self::let_go(&self.shared);
    }
}
