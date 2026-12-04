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

use bytes::Bytes;

use crate::codecs::compression::{Compression, Decoder};
use crate::errors::Error;
use crate::helpers::sync::{Lock, Pace};
use crate::types::{Headers, StreamID};

/// How the readers of one connection's bodies wake the connection.
///
/// A reader marks its stream when it takes octets out of a queue that was
/// holding some, and when it drops its body; the connection takes the marked
/// streams with [`BodySignal::take`] and acts on each.
#[derive(Debug, Default)]
pub struct BodySignal {
    marked: Mutex<Vec<StreamID>>,
    notify: tokio::sync::Notify,
}

impl BodySignal {
    /// A signal with nothing marked.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Marks a stream as needing the connection's attention, and wakes it.
    pub fn mark(&self, stream_id: StreamID) {
        Lock::on(&self.marked).push(stream_id);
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

/// What the two halves of one body share.
#[derive(Debug)]
struct State {
    pieces: VecDeque<Bytes>,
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

        (Self { shared: shared.clone() }, IncomingBody { shared, length, keep_alive: None, decoding: None, pacing: None, deadline: None })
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

        let data = if data.len() < Self::COPY_BELOW { Bytes::copy_from_slice(&data) } else { data };

        let mut state = Lock::on(&self.shared.state);
        if state.abandoned || !matches!(state.ending, Ending::Open) {
            return false;
        }

        state.queued += data.len() as u64;
        state.received += data.len() as u64;
        state.pieces.push_back(data);
        Self::wake(&mut state);
        true
    }

    /// Ends the body, with the trailer section that followed it if any.
    pub fn finish(&self, trailers: Option<Headers>) {
        let mut state = Lock::on(&self.shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Finished(trailers);
            Self::wake(&mut state);
        }
    }

    /// Ends the body short: the reader gets `error` once it has taken what
    /// arrived before it.
    pub fn fail(&self, error: Error) {
        let mut state = Lock::on(&self.shared.state);
        if matches!(state.ending, Ending::Open) {
            state.ending = Ending::Failed(Some(error));
            Self::wake(&mut state);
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

    fn wake(state: &mut State) {
        if let Some(waker) = state.waker.take() {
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
    /// The reader has been told the body ran past it.
    passed: bool,
}

impl Deadline {
    /// `Ready` with the error to hand the reader once the deadline has
    /// passed, ending the body short as [`Pacing::poll`] does; `Pending`
    /// while there is time left, with the timer armed to wake the reader
    /// when there is not.
    fn poll(&mut self, shared: &Shared, context: &mut Context<'_>) -> Poll<Error> {
        if self.passed {
            return Poll::Pending;
        }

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

        self.passed = true;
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
    /// The body has ended, whole or short, and the reader has been told.
    over: bool,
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

        let piece = piece.max(1);
        let decoder = Decoder::new(coding, max)?;
        self.decoding = Some(Box::new(Decoding { decoder, input: Bytes::new(), piece, scratch: Vec::new(), full: false, fed: false, over: false }));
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
        self.deadline = at.map(|at| Box::new(Deadline { at, timer: None, passed: false }));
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

    /// Takes the next piece, waiting for one to arrive.
    ///
    /// `None` once the body has ended whole. A body that ended short returns
    /// its error once, and `None` after that.
    pub async fn next(&mut self) -> Option<Result<Bytes, Error>> {
        std::future::poll_fn(|context| self.poll_next(context)).await
    }

    /// [`IncomingBody::next`], as a poll.
    pub fn poll_next(&mut self, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        let Some(decoding) = &mut self.decoding else {
            return Self::poll_piece(&self.shared, &mut self.pacing, &mut self.deadline, context);
        };

        if decoding.over {
            return Poll::Ready(None);
        }

        loop {
            if !decoding.input.is_empty() || decoding.full {
                if decoding.scratch.len() != decoding.piece {
                    decoding.scratch = vec![0; decoding.piece];
                }

                let (used, written) = match decoding.decoder.decode(&decoding.input, &mut decoding.scratch) {
                    Ok(progress) => progress,
                    Err(error) => {
                        decoding.over = true;
                        decoding.scratch = Vec::new();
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

            match Self::poll_piece(&self.shared, &mut self.pacing, &mut self.deadline, context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(piece))) => {
                    decoding.fed = true;
                    decoding.input = piece;
                }
                Poll::Ready(Some(Err(error))) => {
                    decoding.over = true;
                    decoding.scratch = Vec::new();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    decoding.over = true;
                    decoding.scratch = Vec::new();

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
        state.abandoned = true;
        state.pieces.clear();
        state.taken += std::mem::take(&mut state.queued);
        drop(state);

        shared.signal.mark(shared.stream_id);
    }

    /// Takes the next piece as it arrived from the connection, before any
    /// decoding, held to the pace if there is one.
    fn poll_piece(shared: &Shared, pacing: &mut Option<Box<Pacing>>, deadline: &mut Option<Box<Deadline>>, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        if let Some(deadline) = deadline
            && let Poll::Ready(error) = deadline.poll(shared, context)
        {
            return Poll::Ready(Some(Err(error)));
        }

        match pacing {
            Some(pacing) => pacing.poll(shared, context),
            None => Self::poll_arrived(shared, context),
        }
    }

    /// Takes the next piece as it arrived from the connection, before any
    /// decoding.
    fn poll_arrived(shared: &Shared, context: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        let mut state = Lock::on(&shared.state);

        if !state.demanded {
            state.demanded = true;
            shared.demand.notify_one();
        }

        if let Some(piece) = state.pieces.pop_front() {
            let length = piece.len() as u64;
            state.queued -= length;

            // Only the first octets taken out of a queue need to wake the
            // connection; later ones are picked up when it looks.
            let first = state.taken == 0;
            state.taken += length;
            drop(state);

            if first {
                shared.signal.mark(shared.stream_id);
            }

            return Poll::Ready(Some(Ok(piece)));
        }

        match &mut state.ending {
            Ending::Open => {
                state.waker = Some(context.waker().clone());
                Poll::Pending
            }
            Ending::Finished(_) => Poll::Ready(None),
            Ending::Failed(error) => Poll::Ready(error.take().map(Err)),
        }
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
        if let Some(decoding) = &self.decoding {
            return decoding.over;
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
