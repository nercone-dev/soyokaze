//! The vocabulary every HTTP version shares.
//!
//! The traits a connection satisfies live in [`connection`]; what is here is the
//! machinery the versions share to satisfy them: the [`Buffer`] between a
//! transport and a parser, and the conversion between a [`Message`] and a
//! field list, in [`Fields`]. HTTP/2
//! and HTTP/3 both carry the start line as pseudo-headers, and both must
//! enforce the same rules about them, so doing it once keeps the two from
//! drifting apart.
//!
//! [`connection`]: crate::versions::connection

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::codecs::fields::HeaderField;
use crate::codecs::{hpack, qpack};
use crate::helpers::scan::Scan;
use crate::helpers::sync::Timeout;
use crate::helpers::text::Text;
use crate::tls::Security;
use crate::types::{Body, ConnectionID, Headers, Message, Method, Role, URL, Version};

pub use crate::errors::Error;

impl From<hpack::Error> for Error {
    fn from(err: hpack::Error) -> Self {
        Self::Protocol(format!("hpack: {err}"))
    }
}

impl From<qpack::Error> for Error {
    fn from(err: qpack::Error) -> Self {
        Self::Protocol(format!("qpack: {err}"))
    }
}

/// A multiplicative hasher for stream identifiers.
///
/// Stream keys are small integers handed out in sequence, where a general
/// purpose hash costs more than the lookup it protects.
#[derive(Default)]
pub struct StreamHasher(u64);

impl std::hash::Hasher for StreamHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, octets: &[u8]) {
        for octet in octets {
            self.write_u64(*octet as u64 ^ self.0);
        }
    }

    fn write_u64(&mut self, value: u64) {
        let mixed = value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = mixed ^ mixed >> 32;
    }

    fn write_u32(&mut self, value: u32) {
        self.write_u64(value as u64);
    }
}

/// A map keyed by stream, hashed with [`StreamHasher`].
pub type StreamMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<StreamHasher>>;

/// The read buffer sitting between a transport and a parser.
///
/// Holds whatever has arrived but not yet been consumed, which is what lets a
/// parser ask for a line or a frame without caring how the octets were
/// delivered. Each read is given room to grow: it starts at a
/// [`Buffer::CHUNK_RAMP`]th of [`Buffer::chunk_size`] and doubles up to it as
/// long as reads keep coming back full, so a small request costs a small read
/// while a large body ramps up. How far it ramps is set by the caller, not
/// fixed: [`Limits::read_chunk_size`] is what a connection passes in. It sizes
/// a read rather than capping one — a read that finds spare room already
/// there may return more.
///
/// It survives a protocol switch: an HTTP/1.1 connection that upgrades to
/// WebSocket, or a plaintext connection sniffed for the HTTP/2 preface, hands
/// its buffer to whatever takes over so the octets already read are not lost.
///
/// [`Limits::read_chunk_size`]: crate::types::Limits::read_chunk_size
pub struct Buffer {
    data: BytesMut,
    chunk: usize,
    chunk_size: usize,
    eof: bool,
    /// What the transport failed with after octets that were handed out, kept
    /// for the next read: a transport reports an error once, and reads as
    /// ended afterwards.
    failed: Option<std::io::Error>,
    /// What the peer may be waiting for before it goes on; see [`Patience`].
    patience: Option<std::sync::Arc<Patience>>,
}

/// Why a read may take longer than its deadline: the peer is not late while
/// this end still owes it something.
///
/// A server may send the head of its response, and then wait for the rest of
/// the request before it goes on. So while a request body is being sent, a
/// read that runs out of time starts again, and once the body has gone out
/// the whole timeout is allowed from then. When the body breaks off at its
/// source, each end would wait for the other: a read then ends with the reason as
/// soon as nothing has come for [`Linger::QUIET`].
#[derive(Debug, Default)]
pub struct Patience {
    debt: std::sync::Mutex<Debt>,
    /// Signalled when it turns out that what is owed will not be sent.
    defaulted: tokio::sync::Notify,
}

/// Where what this end owes its peer stands.
#[derive(Debug, Default)]
enum Debt {
    /// Still being sent.
    #[default]
    Owed,
    /// Sent by then, or no longer wanted.
    Settled(std::time::Instant),
    /// Never to be sent, for this reason.
    Defaulted(String),
}

impl Patience {
    /// Something owed from now on.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::default()
    }

    /// Nothing is owed any more.
    pub fn end(&self) {
        let mut debt = crate::helpers::sync::Lock::on(&self.debt);
        if matches!(*debt, Debt::Owed) {
            *debt = Debt::Settled(std::time::Instant::now());
        }
    }

    /// What is owed will not be sent, because of `error`.
    pub fn fail(&self, error: &Error) {
        let mut debt = crate::helpers::sync::Lock::on(&self.debt);
        if matches!(*debt, Debt::Owed) {
            *debt = Debt::Defaulted(error.to_string());
            drop(debt);
            self.defaulted.notify_waiters();
        }
    }

    /// How much longer, in seconds, a read that has waited `timeout` seconds
    /// may wait, or `None` when its time is up.
    pub fn extend(&self, timeout: f64) -> Option<f64> {
        let left = match *crate::helpers::sync::Lock::on(&self.debt) {
            Debt::Settled(ended) => timeout - ended.elapsed().as_secs_f64(),
            Debt::Owed => timeout,
            Debt::Defaulted(_) => 0.0,
        };
        Timeout::armed(left).then_some(left)
    }

    /// Why what was owed will never be sent, once that is so.
    pub fn failure(&self) -> Option<Error> {
        match &*crate::helpers::sync::Lock::on(&self.debt) {
            Debt::Defaulted(reason) => Some(std::io::Error::other(format!("the request body could not be sent: {reason}")).into()),
            _ => None,
        }
    }

    /// Runs `read` under `timeout`, for as long as this allows.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] once the time is up, and
    /// [`Patience::failure`] when nothing came after that.
    pub async fn wait<T>(&self, timeout: f64, read: impl Future<Output = T>) -> Result<T, Error> {
        let mut read = std::pin::pin!(read);
        let mut left = timeout;

        loop {
            // Made before the look at what is owed, so that no change after
            // it is missed.
            let mut defaulted = std::pin::pin!(self.defaulted.notified());
            defaulted.as_mut().enable();

            if let Some(failure) = self.failure() {
                return Timeout::within(Linger::QUIET, read).await.map_err(|_| failure);
            }

            tokio::select! {
                biased;
                done = Timeout::within(left, read.as_mut()) => match done {
                    Ok(done) => return Ok(done),
                    Err(_) if self.failure().is_some() => {}
                    Err(_) => left = self.extend(timeout).ok_or(crate::helpers::sync::Elapsed { seconds: timeout })?,
                },
                () = defaulted => {}
            }
        }
    }
}

/// The staged close of a transport that is done being written to (RFC 9112
/// §9.6).
///
/// A TCP socket closed while input is unread, or that receives more after it
/// was closed, answers with a reset, and a peer that receives the reset may
/// discard what it had not read yet: the end of a response, or the GOAWAY or
/// close frame that explains the close. So an endpoint that wrote its last
/// octet closes its writing side, reads on until the peer has closed too, and
/// only then lets go of the transport.
pub struct Linger;

impl Linger {
    /// How much one read discards.
    pub const READ_SIZE: usize = 4 * 1024;
    /// In seconds, how long the peer may send nothing before it is taken to
    /// have stopped sending: a reset answers only what arrives, so a peer that
    /// is silent loses nothing by the transport going. A second is several
    /// round trips of any usable path.
    pub const QUIET: f64 = 1.0;

    /// Reads and discards what `reader` still gives until it ends, fails or
    /// gives nothing for [`Linger::QUIET`], for at most `timeout` seconds.
    ///
    /// A `timeout` that [`Timeout::armed`] rejects means no lingering at all,
    /// rather than the "wait forever" it means to other timeouts.
    pub async fn drain<R: AsyncRead + Unpin>(reader: &mut R, timeout: f64) {
        if !Timeout::armed(timeout) {
            return;
        }

        let mut scratch = [0u8; Self::READ_SIZE];
        let _ = Timeout::within(timeout, async {
            while let Ok(Ok(read)) = Timeout::within(Self::QUIET, reader.read(&mut scratch)).await
                && read > 0
            {}
        })
        .await;
    }
}

impl Buffer {
    /// The room a read is given before a caller says otherwise.
    pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;
    /// How much smaller the first read is than a fully ramped-up one.
    pub const CHUNK_RAMP: usize = 8;
    /// The most room one read is ever given.
    ///
    /// A read is sized rather than capped by this, so asking for more than the
    /// machine could hand out is asking for an allocation it will refuse — and
    /// a refused allocation ends the process rather than the read. Above this
    /// the ask is taken as this.
    pub const MAXIMUM_CHUNK_SIZE: usize = 64 * 1024 * 1024;
    /// The most a read takes in while the buffer has nothing allocated; see
    /// [`Buffer::poll_read`].
    ///
    /// This much room is set aside on the stack of whatever polls the read,
    /// for the length of one poll. [`Buffer::DEFAULT_CHUNK_SIZE`], so a
    /// connection with the default read size never reads less for it.
    pub const IDLE_READ_SIZE: usize = Self::DEFAULT_CHUNK_SIZE;

    /// Whether a buffer has grown past `idle_capacity` and since emptied out
    /// enough to be worth rebuilding.
    ///
    /// One large message would otherwise leave every idle connection holding a
    /// buffer sized for it, which across many connections is the difference
    /// between idling at a few kilobytes and idling at megabytes. The threshold
    /// is [`Limits::idle_capacity`].
    ///
    /// [`Limits::idle_capacity`]: crate::types::Limits::idle_capacity
    pub fn oversized(capacity: usize, len: usize, idle_capacity: usize) -> bool {
        capacity > idle_capacity && len <= idle_capacity / 2
    }

    /// Gives back the memory an outsized buffer is holding, if there is enough
    /// to be worth it.
    pub fn reclaim_bytes(buffer: &mut BytesMut, idle_capacity: usize) {
        if Self::oversized(buffer.capacity(), buffer.len(), idle_capacity) {
            let mut fresh = BytesMut::new();
            fresh.extend_from_slice(buffer);
            *buffer = fresh;
        }
    }

    /// [`Buffer::reclaim_bytes`] for a plain octet buffer.
    pub fn reclaim_octets(buffer: &mut Vec<u8>, idle_capacity: usize) {
        if Self::oversized(buffer.capacity(), buffer.len(), idle_capacity) {
            buffer.shrink_to(idle_capacity / 2);
        }
    }

    /// An empty buffer reading [`Buffer::DEFAULT_CHUNK_SIZE`] at a time.
    pub fn new() -> Self {
        Self::with_chunk_size(Self::DEFAULT_CHUNK_SIZE)
    }

    /// An empty buffer whose reads are given room ramping up to `chunk_size`.
    pub fn with_chunk_size(chunk_size: usize) -> Self {
        let mut buffer = Self { data: BytesMut::new(), chunk: 0, chunk_size: 0, eof: false, failed: None, patience: None };
        buffer.set_chunk_size(chunk_size);
        buffer
    }

    /// How much room a fully ramped-up read is given.
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Sets how much room a fully ramped-up read is given, and starts the ramp
    /// over from a [`Buffer::CHUNK_RAMP`]th of it.
    ///
    /// A `chunk_size` of zero would ask for nothing at all, so one octet is the
    /// floor, and [`Buffer::MAXIMUM_CHUNK_SIZE`] is the ceiling.
    pub fn set_chunk_size(&mut self, chunk_size: usize) {
        self.chunk_size = chunk_size.clamp(1, Self::MAXIMUM_CHUNK_SIZE);
        self.chunk = (self.chunk_size / Self::CHUNK_RAMP).max(1);
    }

    /// How many octets are buffered but not yet consumed.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether nothing is buffered right now.
    ///
    /// This says nothing about whether more will arrive; see [`Buffer::eof`].
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Whether the transport has reported end of file.
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// The buffered octets.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// The buffered octets, for a parser that takes from the front itself.
    ///
    /// A parser that splits a whole frame off the front — as
    /// [`h2::Frame::parse`] and [`h3::Frame::parse`] do — cannot go through
    /// [`Buffer::as_slice`] and [`Buffer::consume`] without working out the
    /// length a second time.
    ///
    /// [`h2::Frame::parse`]: crate::versions::h2::Frame::parse
    /// [`h3::Frame::parse`]: crate::versions::h3::Frame::parse
    pub fn as_bytes_mut(&mut self) -> &mut BytesMut {
        &mut self.data
    }

    /// Drops the first `count` octets, or all of them if fewer are buffered.
    pub fn consume(&mut self, count: usize) {
        self.data.advance(count.min(self.data.len()));
    }

    /// How much the buffer has allocated.
    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }

    /// Gives back memory the buffer no longer needs; see [`Buffer::reclaim_bytes`].
    pub fn reclaim(&mut self, idle_capacity: usize) {
        Self::reclaim_bytes(&mut self.data, idle_capacity);
    }

    /// Splits the first `count` octets off, or all of them if fewer are buffered.
    pub fn take(&mut self, count: usize) -> BytesMut {
        self.data.split_to(count.min(self.data.len()))
    }

    /// Reads once from the transport.
    ///
    /// Returns `false` at end of file, after which further calls return
    /// `false` without touching the transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] when nothing arrives in time,
    /// [`Error::Closed`] when the transport ends without saying it is done
    /// ([`UnexpectedEof`], which a TLS stream reports for an end with no
    /// closure alert), and [`Error::IO`] when it fails.
    ///
    /// [`UnexpectedEof`]: std::io::ErrorKind::UnexpectedEof
    pub async fn fill<T>(&mut self, transport: &mut T, timeout: f64) -> Result<bool, Error>
    where
        T: AsyncRead + Unpin,
    {
        if self.eof {
            return Ok(false);
        }

        let patience = self.patience.clone();
        let reading = std::future::poll_fn(|context| self.poll_read(transport, context));
        let read = match patience {
            Some(patience) => patience.wait(timeout, reading).await?,
            None => Timeout::within(timeout, reading).await?,
        };
        let read = match read {
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
            read => read?,
        };
        if read == 0 {
            self.eof = true;
            return Ok(false);
        }

        if read >= self.chunk {
            self.chunk = self.chunk.saturating_mul(2).min(self.chunk_size);
        }

        Ok(true)
    }

    /// Has reads wait as long as `patience` says past their timeout.
    pub fn set_patience(&mut self, patience: Option<std::sync::Arc<Patience>>) {
        self.patience = patience;
    }

    /// Why what the peer may have waited for was never sent, when that is so;
    /// see [`Patience::failure`].
    pub fn failure(&self) -> Option<Error> {
        self.patience.as_ref().and_then(|patience| patience.failure())
    }

    /// Reads once into the buffer, without holding memory while the read
    /// waits on an empty buffer.
    ///
    /// A connection waiting for its next request (or an HTTP/2 connection
    /// waiting for its next frame) usually has nothing buffered, and a read
    /// needs its room set aside before it waits. Kept for the whole wait,
    /// that room is what every idle connection costs. So a read that finds
    /// the buffer empty and would wait gives the buffer's memory back, and
    /// while nothing is allocated a read goes into room on the stack
    /// ([`Buffer::IDLE_READ_SIZE`] at most) and only what arrived is copied
    /// into a freshly allocated buffer; when that room came back full, the
    /// read goes on into the new buffer up to its usual room, so a large
    /// read is not cut short by the stack. A buffer that is never left empty
    /// and waiting (a body arriving faster than it is read) keeps its
    /// memory and reads straight into it.
    ///
    /// Returns the number of octets read, zero at end of file.
    ///
    /// # Errors
    ///
    /// Returns the transport's error.
    pub fn poll_read<T>(&mut self, transport: &mut T, context: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<usize>>
    where
        T: AsyncRead + Unpin,
    {
        if let Some(error) = self.failed.take() {
            return std::task::Poll::Ready(Err(error));
        }

        if self.data.capacity() == 0 {
            let mut room = [std::mem::MaybeUninit::<u8>::uninit(); Self::IDLE_READ_SIZE];
            let room = &mut room[..self.chunk.min(Self::IDLE_READ_SIZE)];
            let mut read = tokio::io::ReadBuf::uninit(room);
            std::task::ready!(std::pin::Pin::new(&mut *transport).poll_read(context, &mut read))?;

            let arrived = read.filled();
            let filled = read.remaining() == 0;
            if !arrived.is_empty() {
                self.data.reserve(self.chunk.max(arrived.len()));
                self.data.extend_from_slice(arrived);
            }
            let mut count = arrived.len();

            // The room on the stack was full, so more is likely waiting: give
            // the read the rest of its room in the buffer just allocated, as
            // a read into an allocated buffer would have had. What is not
            // there yet is left for the next read.
            if filled && count < self.chunk {
                let mut room = (&mut self.data).limit(self.chunk - count);
                match std::pin::pin!(transport.read_buf(&mut room)).poll(context) {
                    std::task::Poll::Ready(Ok(more)) => count += more,
                    std::task::Poll::Ready(Err(error)) => self.failed = Some(error),
                    std::task::Poll::Pending => {}
                }
            }
            return std::task::Poll::Ready(Ok(count));
        }

        self.data.reserve(self.chunk);
        // reserve() sets a minimum. Spare capacity from an earlier read
        // must not increase the amount offered to this one.
        let mut room = (&mut self.data).limit(self.chunk);
        let polled = std::pin::pin!(transport.read_buf(&mut room)).poll(context);
        if polled.is_pending() && self.data.is_empty() {
            self.data = BytesMut::new();
        }
        polled
    }

    /// Reads until at least `count` octets are buffered, and returns them.
    ///
    /// The octets stay buffered; consume them with [`Buffer::consume`] or
    /// [`Buffer::take`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the transport ends before `count` octets
    /// arrive, and otherwise as [`Buffer::fill`].
    pub async fn require<T>(&mut self, transport: &mut T, count: usize, timeout: f64) -> Result<&[u8], Error>
    where
        T: AsyncRead + Unpin,
    {
        while self.data.len() < count && self.fill(transport, timeout).await? {}

        if self.data.len() < count {
            return Err(Error::Closed);
        }

        Ok(&self.data[..count])
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

/// The conversion between a [`Message`] and the field list HTTP/2 and HTTP/3
/// frame.
///
/// Both versions carry the start line as pseudo-headers and both must enforce
/// the same rules about them, so it is done once here rather than twice.
pub struct Fields;

impl Fields {
    /// The pseudo-headers a request may carry.
    pub const PSEUDO_REQUEST: &[&str] = &[":method", ":scheme", ":authority", ":path", ":protocol"];
    /// The pseudo-headers a response may carry.
    pub const PSEUDO_RESPONSE: &[&str] = &[":status"];

    /// Fields that describe the HTTP/1.x connection rather than the message.
    ///
    /// These have no meaning above HTTP/1.1 and must not be framed there, since
    /// a peer that honoured them could be talked into changing how the
    /// connection itself is read.
    pub const CONNECTION_SPECIFIC: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"];

    /// Fields that must never appear in a trailer section, beside the
    /// [`Fields::CONNECTION_SPECIFIC`] ones.
    ///
    /// RFC 9110 §6.5.1: "Many fields cannot be processed outside the header
    /// section because their evaluation is necessary prior to receiving the
    /// content, such as those that describe message framing, routing,
    /// authentication, request modifiers, response controls, or content
    /// format", and a sender must not generate one unless the field's
    /// definition allows it in trailers. None of these does. By category:
    ///
    /// - framing: `content-length`, `trailer` (`transfer-encoding` is
    ///   connection-specific);
    /// - routing: `host`;
    /// - request modifiers — controls (RFC 9110 §7.6.2, §10.1) and
    ///   conditionals (§13): `expect`, `max-forwards`, `te`, `range`,
    ///   `if-match`, `if-none-match`, `if-modified-since`,
    ///   `if-unmodified-since`, `if-range`;
    /// - authentication (RFC 9110 §11, RFC 6265): `authorization`,
    ///   `proxy-authorization`, `www-authenticate`, `proxy-authenticate`,
    ///   `cookie`, `set-cookie`;
    /// - response controls (RFC 9110 §10.2, RFC 9111 §5): `age`,
    ///   `cache-control`, `expires`, `location`, `retry-after`, `vary`;
    /// - content format: `content-encoding`, `content-type`, `content-range`.
    ///
    /// A message carrying one is refused, on receipt as well as on sending,
    /// rather than having the field dropped: see `.docs/security/messages.md`.
    pub const FORBIDDEN_TRAILERS: &[&str] = &[
        "content-length",
        "trailer",
        "host",
        "expect",
        "max-forwards",
        "te",
        "range",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "if-range",
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "cookie",
        "set-cookie",
        "age",
        "cache-control",
        "expires",
        "location",
        "retry-after",
        "vary",
        "content-encoding",
        "content-type",
        "content-range",
    ];

    /// Whether a field name is a pseudo-header's.
    ///
    /// RFC 9113 §8.3 and RFC 9114 §4.3: a pseudo-header is exactly a name
    /// beginning with a colon, and a colon may not appear in a token, so no
    /// ordinary field can be taken for one.
    pub fn pseudo(name: &str) -> bool {
        matches!(name.as_bytes().first(), Some(b':'))
    }

    /// Whether a field name is one of [`Fields::CONNECTION_SPECIFIC`].
    ///
    /// The length and the first octet together name at most one candidate, so
    /// an ordinary field is turned away without comparing anything. Every
    /// field of every section framed or received goes through this.
    pub fn connection_specific(name: &str) -> bool {
        let Some(first) = name.as_bytes().first() else {
            return false;
        };

        match (name.len(), first) {
            (7, b'u') => name == "upgrade",
            (10, b'c') => name == "connection",
            (10, b'k') => name == "keep-alive",
            (16, b'p') => name == "proxy-connection",
            (17, b't') => name == "transfer-encoding",
            _ => false,
        }
    }

    /// Whether a field name may not appear in a trailer section.
    ///
    /// The [`Fields::FORBIDDEN_TRAILERS`] and the
    /// [`Fields::CONNECTION_SPECIFIC`] ones alike, since neither belongs after
    /// a body. `name` is compared as given, so it must already be lowercase,
    /// as every received name is by the time this is asked.
    ///
    /// The list is searched rather than mirrored in a hand-written match: it
    /// is asked only of trailer fields, which are few and rare, and one list
    /// cannot drift from a copy of itself.
    pub fn forbidden_trailer(name: &str) -> bool {
        Self::connection_specific(name) || Self::FORBIDDEN_TRAILERS.contains(&name)
    }

    /// Checks one field of a section HTTP/2 or HTTP/3 delivered.
    ///
    /// RFC 9113 §8.2.1 and RFC 9114 §4.2: a name is a lowercase token and a
    /// value carries no control octet and no surrounding whitespace. Both are
    /// enforced here rather than left to whatever reads the section, because a
    /// message framed over a binary version may be forwarded over HTTP/1.1,
    /// where a CRLF in either would write a field of its own.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] naming which of the two was broken.
    pub fn check(field: &HeaderField) -> Result<(), Error> {
        if !HeaderField::is_lowercase_name(&field.name) {
            return Err(Error::Protocol(format!("field name {:?} is not a lowercase token", field.name)));
        }

        if !HeaderField::is_value(&field.value) {
            return Err(Error::Protocol(format!("field value of {:?} is not a field value", field.name)));
        }

        Ok(())
    }

    /// Whether a `:scheme` value is a scheme at all.
    ///
    /// `scheme` of RFC 3986 §3.1: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
    /// RFC 9113 §8.3.1 and RFC 9114 §4.3.1 carry the target URI's scheme here,
    /// and anything else would be rebuilt into a URI that means something the
    /// peer did not send.
    pub fn is_scheme(scheme: &str) -> bool {
        let mut octets = scheme.bytes();

        octets.next().is_some_and(|first| first.is_ascii_alphabetic())
            && octets.all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'-' | b'.'))
    }

    /// Whether a `:path` value is one `method` may carry.
    ///
    /// RFC 9113 §8.3.1 and RFC 9114 §4.3.1: an `http` or `https` target's
    /// path begins with `/`, and the one exception is the `*` an `OPTIONS`
    /// request for the server as a whole carries. Forwarded over HTTP/1.1, a
    /// path that began with anything else would become an absolute-form or
    /// authority-form target, naming a different resource than the one this
    /// end checked.
    pub fn is_path(path: &str, method: Method) -> bool {
        path.starts_with('/') || (path == "*" && method == Method::OPTIONS)
    }

    /// The length a message's `Content-Length` declares, if it declares one.
    ///
    /// The one rule every version reads the field by. RFC 9110 §8.6: the value
    /// is `1*DIGIT`, but a field repeated across lines, or a comma-separated
    /// list in one, may reach a recipient; it may take a list whose members
    /// are all the same number as that number, and must otherwise treat the
    /// message as an unrecoverable error. Identical members are accepted here,
    /// in every version alike, so that a message one version accepts is not
    /// refused by another after passing through a proxy; anything else —
    /// members that differ, an empty member, one that is not a number or will
    /// not fit in 64 bits — is refused, which RFC 9112 §6.3, RFC 9113 §8.1.1
    /// and RFC 9114 §4.1.2 each make malformed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a member that is not a number, or for
    /// members that disagree.
    pub fn content_length(headers: &Headers) -> Result<Option<u64>, Error> {
        let mut length: Option<u64> = None;

        // Read as octets: a value that is not UTF-8 is not a number either,
        // and must be refused rather than passed over as a string view would.
        for member in headers.get_all_bytes("content-length").flat_map(|value| value.split(|octet| *octet == b',')) {
            let parsed = Self::content_length_value(Scan::trim_whitespace(member))?;

            if length.is_some_and(|seen| seen != parsed) {
                return Err(Error::Protocol("Content-Length values disagree".into()));
            }
            length = Some(parsed);
        }

        Ok(length)
    }

    /// Reads one `Content-Length` value.
    ///
    /// Only digits are accepted — no sign, no whitespace, no `+` — since
    /// anything looser lets two intermediaries read one field as two different
    /// lengths.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the value is not a run of digits, or
    /// does not fit in a `u64`.
    pub fn content_length_value(value: impl AsRef<[u8]>) -> Result<u64, Error> {
        let value = value.as_ref();

        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(Error::Protocol(format!("Content-Length \"{}\" is not a number", value.escape_ascii())));
        }

        value
            .iter()
            .try_fold(0u64, |length, digit| length.checked_mul(10)?.checked_add(u64::from(digit - b'0')))
            .ok_or_else(|| Error::Protocol(format!("Content-Length \"{}\" does not fit", value.escape_ascii())))
    }

    /// Brings the length of a streamed body and the `Content-Length` of the
    /// message it belongs to into agreement, before the field section goes
    /// out, and returns the length the stream must be held to.
    ///
    /// `length` is the stream's own length, `None` when it has none or is
    /// being coded. A stream that knows its length and goes out under no
    /// `Content-Length` has one added, so the peer can tell how much is
    /// coming. A stream that does not is held to the length the section
    /// declares. A stream whose length differs from the declared one is
    /// refused, since RFC 9113 §8.1.1 and RFC 9114 §4.1.2 make such a message
    /// malformed and the peer would reset it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the two disagree, and otherwise as
    /// [`Fields::content_length`].
    pub fn measure(headers: &mut Headers, length: Option<u64>) -> Result<Option<u64>, Error> {
        match (Self::content_length(headers)?, length) {
            (Some(declared), Some(length)) if declared != length => {
                Err(Error::Protocol(format!("Content-Length says {declared} octets but the body is {length}")))
            }
            (Some(declared), _) => Ok(Some(declared)),
            (None, Some(length)) => {
                headers.append_lowercase("content-length", length.to_string());
                Ok(Some(length))
            }
            (None, None) => Ok(None),
        }
    }

    /// Turns a decoded trailer section into the [`Headers`] a message carries.
    ///
    /// The counterpart of [`Fields::into_message`] for the fields that follow
    /// a body: the same octet rules apply, no pseudo-header may appear, and
    /// nothing that frames or routes the message may either.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] as [`Fields::check`] does, when a
    /// pseudo-header appears, and when the section carries a
    /// [`Fields::forbidden_trailer`].
    pub fn into_trailers(fields: Vec<HeaderField>) -> Result<Headers, Error> {
        let mut present = 0u32;

        for field in &fields {
            Self::check_trailer(field)?;
            present |= Headers::well_known(&field.name);
        }

        Ok(Headers::adopt(fields, present))
    }

    /// Checks a trailer section about to be sent over HTTP/2 or HTTP/3, as
    /// [`Fields::check_trailer`] checks each of its fields.
    ///
    /// The sending counterpart of [`Fields::into_trailers`]. It is asked
    /// before anything of the message is written, so a refused section
    /// leaves no stream, no compression state and nothing half sent behind.
    /// HTTP/1.x holds a section to [`Fields::forbidden_trailer`] alone and
    /// writes the fields by its own octet rules (`h1::Field::write`).
    ///
    /// # Errors
    ///
    /// As [`Fields::check_trailer`].
    pub fn check_trailers(trailers: &Headers) -> Result<(), Error> {
        trailers.fields().iter().try_for_each(Self::check_trailer)
    }

    /// Checks one field of a trailer section, received or about to be sent.
    ///
    /// No pseudo-header (RFC 9113 §8.1, RFC 9114 §4.1), the octet rules of
    /// [`Fields::check`], and no [`Fields::forbidden_trailer`]. A sender is
    /// held to the same list a receiver is, since RFC 9110 §6.5.1 forbids
    /// generating such a trailer in the first place.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] naming the rule broken.
    pub fn check_trailer(field: &HeaderField) -> Result<(), Error> {
        if Self::pseudo(&field.name) {
            return Err(Error::Protocol("trailer section carries a pseudo-header".into()));
        }

        Self::check(field)?;

        if Self::forbidden_trailer(&field.name) {
            return Err(Error::Protocol(format!("field {:?} cannot appear in a trailer section", field.name)));
        }

        Ok(())
    }

    /// A status code as the three digits `:status` carries.
    ///
    /// Codes outside three digits fall back to a plain decimal rendering; the
    /// message will be rejected elsewhere, but formatting it must not panic.
    pub fn status(status_code: u16) -> Text {
        if !(100..1000).contains(&status_code) {
            return Text::from_string(status_code.to_string());
        }

        let digits = [b'0' + (status_code / 100) as u8, b'0' + (status_code / 10 % 10) as u8, b'0' + (status_code % 10) as u8];

        Text::from_utf8_lossy(&digits)
    }

    /// Turns a [`Message`] into the field list HTTP/2 and HTTP/3 frame.
    ///
    /// The start line becomes pseudo-headers, which lead the list as the format
    /// requires. `Host` is dropped in favour of `:authority`, since the two say
    /// the same thing and sending both invites disagreement. A `CONNECT` without
    /// `:protocol` carries its authority as `:authority` and nothing else, because
    /// it names a tunnel rather than a resource.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the message is neither a request nor a
    /// response, when its status code is outside 100 to 599 (RFC 9110 §15),
    /// when a 1xx or a 204 carries `Content-Length` (RFC 9110 §8.6), or when
    /// it carries a [`Fields::CONNECTION_SPECIFIC`] field, which has no
    /// meaning above HTTP/1.1.
    pub fn of(message: &Message) -> Result<Vec<HeaderField>, Error> {
        let mut fields = Vec::new();
        Self::write(message, &mut fields)?;
        Ok(fields)
    }

    /// [`Fields::of`], appending to a list the caller owns.
    ///
    /// A connection frames a message on every send, and the list is the same
    /// shape every time; keeping one and refilling it is what stops each
    /// message paying for a list of its own.
    ///
    /// # Errors
    ///
    /// As [`Fields::of`]. The list may hold a partial field list when this
    /// fails.
    pub fn write(message: &Message, fields: &mut Vec<HeaderField>) -> Result<(), Error> {
        fields.reserve(Self::PSEUDO_REQUEST.len() + message.headers.len());

        if let Some(method) = message.method {
            let target = message.target.as_deref().unwrap_or("/");
            let headers = &message.headers;

            fields.push(HeaderField::new(":method", method.as_str()));

            // Read as held: a value that is not UTF-8 is still there, and
            // must not be taken for an absent one.
            let protocol = headers.first(":protocol");
            if method == Method::CONNECT && protocol.is_none() {
                if !URL::is_authority(target) {
                    return Err(Error::Protocol(format!("authority {target:?} is malformed")));
                }

                fields.push(HeaderField::new(":authority", target));
            } else {
                if !URL::is_target(target) {
                    return Err(Error::Protocol(format!("request target {target:?} is malformed")));
                }

                fields.push(HeaderField::new(":scheme", if message.security.secure { "https" } else { "http" }));

                if let Some(authority) = headers.first("host") {
                    if !authority.to_str().is_some_and(URL::is_authority) {
                        return Err(Error::Protocol(format!("authority {authority:?} is malformed")));
                    }

                    fields.push(HeaderField::new(":authority", authority.clone()));
                }

                fields.push(HeaderField::new(":path", target));

                if let Some(protocol) = protocol {
                    fields.push(HeaderField::new(":protocol", protocol.clone()));
                }
            }
        } else if let Some(status_code) = message.status_code {
            if !crate::responses::Status::CODES.contains(&status_code) {
                return Err(Error::Protocol(format!("status code {status_code} is outside 100 to 599")));
            }

            // RFC 9110 §8.6: "A server MUST NOT send a Content-Length header
            // field in any response with a status code of 1xx (Informational)
            // or 204 (No Content)."
            if matches!(status_code, 100..=199 | 204) && message.headers.contains("content-length") {
                return Err(Error::Protocol(format!("a {status_code} response carries no Content-Length")));
            }

            fields.push(HeaderField::new(":status", Self::status(status_code)));
        } else {
            return Err(Error::Protocol("message is neither a request nor a response".into()));
        }

        {
            let headers = &message.headers;
            for field in headers.fields() {
                if Self::pseudo(&field.name) || field.name == "host" {
                    continue;
                }

                Self::check(field)?;

                if Self::connection_specific(&field.name) {
                    return Err(Error::Protocol(format!("connection-specific field {:?} cannot be framed", field.name)));
                }

                fields.push(field.clone());
            }
        }

        Ok(())
    }

    /// [`Fields::into_message`] over a borrowed field list.
    ///
    /// # Errors
    ///
    /// As [`Fields::into_message`].
    pub fn message(fields: &[HeaderField], version: Version) -> Result<Message, Error> {
        let mut owned = Vec::with_capacity(HeaderField::section_hint(fields.len()));
        owned.extend_from_slice(fields);
        Self::into_message(owned, version)
    }

    /// Turns a decoded field list back into a [`Message`], enforcing the rules
    /// HTTP/2 and HTTP/3 share.
    ///
    /// `:authority` is written back out as `Host`, so a handler sees one
    /// authority field whatever version delivered it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the field list breaks any of the rules
    /// both versions impose: a field name or value [`Fields::check`] refuses; a
    /// [`Fields::CONNECTION_SPECIFIC`] field; a `TE` asking for anything but
    /// trailers; a pseudo-header after a regular field, undefined, repeated, or
    /// belonging to the other kind of message; a `:method` that is not a
    /// token or is longer than
    /// [`ExtensionMethod::CAPACITY`](crate::types::ExtensionMethod::CAPACITY); a `:status` that is not three digits or is outside 100 to 599; a `:scheme`,
    /// `:path` or `:authority` that is malformed (see [`Fields::is_scheme`],
    /// [`Fields::is_path`] and [`Authority::split`]); neither `:method`
    /// nor `:status`; a request without both a scheme and a non-empty path; a
    /// `CONNECT` carrying more than an authority; or a `:protocol` on anything
    /// but a `CONNECT`.
    ///
    /// Whether this end allowed extended `CONNECT` at all is a setting of the
    /// connection, not something the section can say, so a version checks
    /// that for itself.
    pub fn into_message(fields: Vec<HeaderField>, version: Version) -> Result<Message, Error> {
        // Seen-bits for each pseudo-header, so a repeat can be caught.
        const PSEUDO_METHOD: u8 = 1 << 0;
        const PSEUDO_STATUS: u8 = 1 << 1;
        const PSEUDO_SCHEME: u8 = 1 << 2;
        const PSEUDO_PATH: u8 = 1 << 3;
        const PSEUDO_AUTHORITY: u8 = 1 << 4;
        const PSEUDO_PROTOCOL: u8 = 1 << 5;

        let mut message = Message::new(version);
        let mut regular = false;
        let mut crumbs = 0u32;

        // Gathered as the section is walked, so that building the [`Headers`]
        // costs nothing more: every field is looked at here anyway, and being
        // lowercase is what `Fields::check` has just established.
        let mut present = 0u32;
        let mut seen = 0u8;
        let mut authority: Option<Text> = None;
        let mut path: Option<Text> = None;
        let mut scheme: Option<Text> = None;

        // The list is walked by reference and then becomes the field section
        // as it stands: a decoded block already is what a section holds, so
        // rebuilding one field at a time would copy every field to no end.
        for field in &fields {
            if !Self::pseudo(&field.name) {
                Self::check(field)?;

                if Self::connection_specific(&field.name) {
                    return Err(Error::Protocol(format!("connection-specific field {:?} cannot be framed", field.name)));
                }

                // RFC 9113 §8.2.2 and RFC 9114 §4.2 admit `trailers` alone;
                // like every transfer-coding name it is case-insensitive
                // (RFC 9110 §10.1.4), and the OWS around a value is not part
                // of it (RFC 9110 §5.5).
                if field.name == "te" && !field.value.as_bytes().trim_ascii().eq_ignore_ascii_case(b"trailers") {
                    return Err(Error::Protocol("TE may only request trailers".into()));
                }

                present |= Headers::well_known(&field.name);
                crumbs += u32::from(field.name == "cookie");
                regular = true;
                continue;
            }

            if regular {
                return Err(Error::Protocol(format!("pseudo-header {:?} follows a regular field", field.name)));
            }

            // A pseudo-header's name is matched exhaustively below, so only its
            // value is left to hold to the same octet rules a regular field's
            // is held to.
            if !HeaderField::is_value(&field.value) {
                return Err(Error::Protocol(format!("pseudo-header {:?} carries a malformed value", field.name)));
            }

            let pseudo = match field.name.as_str() {
                ":method" => PSEUDO_METHOD,
                ":status" => PSEUDO_STATUS,
                ":scheme" => PSEUDO_SCHEME,
                ":path" => PSEUDO_PATH,
                ":authority" => PSEUDO_AUTHORITY,
                ":protocol" => PSEUDO_PROTOCOL,
                name => return Err(Error::Protocol(format!("pseudo-header {name:?} is not defined"))),
            };

            if seen & pseudo != 0 {
                return Err(Error::Protocol(format!("pseudo-header {:?} is repeated", field.name)));
            }
            seen |= pseudo;

            // Every pseudo-header carries text — a method token, three
            // digits, a scheme, an authority, a path — so a value that is not
            // UTF-8 cannot be any of them.
            let Some(value) = field.value.to_str() else {
                return Err(Error::Protocol(format!("pseudo-header {:?} carries a value that is not UTF-8", field.name)));
            };
            // The value as `Text`, sharing its octets rather than copying them.
            let text = || Text::from_octets(field.value.clone()).unwrap_or_default();

            match pseudo {
                PSEUDO_METHOD => {
                    // RFC 9113 §8.3.1 and RFC 9114 §4.3.1 carry the method
                    // of RFC 9110 §9.1: any token. One this end cannot hold
                    // (past ExtensionMethod::CAPACITY) is refused like a
                    // malformed one: there is no message to hand a handler.
                    let method = Method::from_bytes(value.as_bytes()).map_err(|_| {
                        Error::Protocol(format!("method {value:?} is not a token of at most {} octets", crate::types::ExtensionMethod::CAPACITY))
                    })?;
                    message.method = Some(method);
                }
                PSEUDO_STATUS => {
                    if value.len() != 3 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(Error::Protocol(format!("status {value:?} is not three digits")));
                    }
                    let status_code = value.parse().map_err(|_| Error::Protocol(format!("status {value:?} is not three digits")))?;
                    if !crate::responses::Status::CODES.contains(&status_code) {
                        return Err(Error::Protocol(format!("status code {status_code} is outside 100 to 599")));
                    }
                    message.status_code = Some(status_code);
                }
                PSEUDO_SCHEME => {
                    if !Self::is_scheme(value) {
                        return Err(Error::Protocol(format!("scheme {value:?} is malformed")));
                    }
                    message.security.secure = value == "https";
                    scheme = Some(text());
                }
                PSEUDO_AUTHORITY => {
                    if !Authority::split(value).is_some() {
                        return Err(Error::Protocol(format!("authority {value:?} is malformed")));
                    }
                    authority = Some(text());
                }
                PSEUDO_PATH => {
                    // A path carrying a space or a CRLF would write a second
                    // request line if this message were forwarded over
                    // HTTP/1.1, so it is refused here rather than there.
                    if !URL::is_target(value) {
                        return Err(Error::Protocol(format!("path {value:?} is malformed")));
                    }
                    path = Some(text());
                }
                _ => {}
            }
        }

        let stray = if message.method.is_some() {
            (seen & PSEUDO_STATUS != 0).then_some(":status")
        } else {
            [(PSEUDO_METHOD, ":method"), (PSEUDO_SCHEME, ":scheme"), (PSEUDO_PATH, ":path"), (PSEUDO_AUTHORITY, ":authority"), (PSEUDO_PROTOCOL, ":protocol")]
                .into_iter()
                .find_map(|(bit, name)| (seen & bit != 0).then_some(name))
        };

        if let Some(name) = stray {
            return Err(Error::Protocol(format!("pseudo-header {name:?} does not belong to this message")));
        }

        if message.method.is_none() && message.status_code.is_none() {
            return Err(Error::Protocol("message has neither :method nor :status".into()));
        }

        let fields = if crumbs > 1 { Self::join_cookies(fields) } else { fields };
        let mut headers = Headers::adopt(fields, present);

        if let Some(method) = message.method {
            // RFC 8441 §4 and RFC 9220 §3: `:protocol` turns a CONNECT into an
            // extended one, and means nothing on any other method.
            if seen & PSEUDO_PROTOCOL != 0 && method != Method::CONNECT {
                return Err(Error::Protocol(format!("pseudo-header \":protocol\" rides on {} rather than CONNECT", method.as_str())));
            }

            if method == Method::CONNECT && seen & PSEUDO_PROTOCOL == 0 {
                message.target = authority.clone();
                if message.target.is_none() || seen & (PSEUDO_SCHEME | PSEUDO_PATH) != 0 {
                    return Err(Error::Protocol("CONNECT carries an authority and nothing else".into()));
                }
                if !message.target.as_deref().is_some_and(Authority::is_tunnel_target) {
                    return Err(Error::Protocol("CONNECT names no usable port".into()));
                }
            } else {
                let path = path.unwrap_or_default();
                if path.is_empty() || seen & PSEUDO_SCHEME == 0 {
                    return Err(Error::Protocol("request needs both a scheme and a non-empty path".into()));
                }
                if !Self::is_path(&path, method) {
                    return Err(Error::Protocol(format!("path {path:?} is not one {} may carry", method.as_str())));
                }
                message.target = Some(path);
            }

            Self::check_host(scheme.as_deref(), authority.as_deref(), &headers)?;

            if let Some(authority) = authority {
                headers.set("host", authority);
            }
        }

        message.headers = headers;
        Ok(message)
    }

    /// Joins every `cookie` field into the first, with `"; "` between them.
    ///
    /// HTTP/2 and HTTP/3 let a sender split the field so that each cookie
    /// compresses on its own. RFC 9113 §8.2.3 and RFC 9114 §4.2.1 have the
    /// pieces joined with exactly that delimiter before the section is handed
    /// to anything else, HTTP/1.1 or an application, since `Cookie` is no
    /// list and a second field line of it is not read. Never indexed once any
    /// of the pieces was.
    pub fn join_cookies(fields: Vec<HeaderField>) -> Vec<HeaderField> {
        let cookies = || fields.iter().filter(|field| field.name == "cookie");
        let joined = cookies().map(|field| field.value.as_bytes()).collect::<Vec<_>>().join(&b"; "[..]);
        let never_indexed = cookies().any(|field| field.never_indexed);
        let mut joined = Some(HeaderField::new("cookie", joined).with_never_indexed(never_indexed));

        fields.into_iter().filter_map(|field| if field.name == "cookie" { joined.take() } else { Some(field) }).collect()
    }

    /// Checks the `Content-Length` a message declares against the `length`
    /// its body, held in memory, turned out to have.
    ///
    /// A message that says otherwise is malformed (RFC 9113 §8.1.1, RFC 9114
    /// §4.1.2), so it is refused before any of it is sent, as
    /// [`OutboundFraming::plan`] does for HTTP/1.1.
    ///
    /// [`OutboundFraming::plan`]: crate::versions::h1::OutboundFraming::plan
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the two differ, or the field is not a
    /// length.
    pub fn check_length(headers: &Headers, length: u64) -> Result<(), Error> {
        match Self::content_length(headers)? {
            Some(declared) if declared != length => Err(Error::Protocol(format!("Content-Length says {declared} octets but the body is {length}"))),
            _ => Ok(()),
        }
    }

    /// Holds a request's `Host` field to its `:authority` pseudo-header.
    ///
    /// RFC 9113 §8.3.1 and RFC 9114 §4.3.1: a request whose `:scheme` has a
    /// mandatory authority component — `http` and `https` among them — must
    /// carry `:authority` or `Host`; where both are present they must name the
    /// same authority, and RFC 9113 has a server treat one that does not as
    /// malformed. Otherwise the `Host` would be quietly replaced, and a
    /// proxy or access check that read one of the two would act on a
    /// different authority than the one the request is served for. More than
    /// one `Host` is refused as RFC 9112 §3.2 refuses it, since there is no
    /// telling which one the sender meant; so is a `Host` that is not an
    /// authority at all, such as an empty one, which RFC 9114 §4.3.1 forbids.
    ///
    /// The two are compared as RFC 3986 §6.2.2.1 and §6.2.3 normalise an
    /// authority: the host without regard to case, and a port that is empty
    /// or the scheme's default the same as no port.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for any of the above.
    pub fn check_host(scheme: Option<&str>, authority: Option<&str>, headers: &Headers) -> Result<(), Error> {
        // Counted and read as held, so a `Host` that is not UTF-8 is a
        // `Host` that is not an authority, not one that is not there.
        let mut hosts = headers.get_all_bytes("host");
        let host = hosts.next();

        if hosts.next().is_some() {
            return Err(Error::Protocol("Host is repeated".into()));
        }

        let host = match host {
            Some(host) => match std::str::from_utf8(host).ok().filter(|host| Authority::split(host).is_some()) {
                Some(host) => Some(host),
                None => return Err(Error::Protocol(format!("Host \"{}\" is not an authority", host.escape_ascii()))),
            },
            None => None,
        };

        match (authority, host) {
            (Some(authority), Some(host)) if !Self::same_authority(scheme, authority, host) => {
                Err(Error::Protocol(format!("Host {host:?} differs from :authority {authority:?}")))
            }
            (None, None) if scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) => {
                Err(Error::Protocol("request carries neither :authority nor Host".into()))
            }
            _ => Ok(()),
        }
    }

    /// Whether two authorities name the same host and port under `scheme`,
    /// normalised as RFC 3986 §6.2.2.1 and §6.2.3 describe; see
    /// [`Fields::check_host`].
    pub fn same_authority(scheme: Option<&str>, left: &str, right: &str) -> bool {
        let default = match scheme {
            Some(scheme) if scheme.eq_ignore_ascii_case("http") => Some("80"),
            Some(scheme) if scheme.eq_ignore_ascii_case("https") => Some("443"),
            _ => None,
        };

        let normalise = |authority: &str| -> Option<(String, Option<String>)> {
            let (host, port) = Authority::split(authority)?;
            let port = port.filter(|port| !port.is_empty() && Some(*port) != default);
            Some((host.to_ascii_lowercase(), port.map(str::to_owned)))
        };

        match (normalise(left), normalise(right)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    }
}

/// The steps every version takes on a message it receives or sends, which
/// depend on the connection rather than on how the version frames it.
///
/// Each is one rule written once, so the versions cannot drift apart on it;
/// when it is taken is each version's business. What differs by version —
/// how a body is framed, which octets a field may carry on the wire — stays
/// with the version.
impl Message {
    /// Checks the `Content-Length` the message declares against a body held
    /// in memory, or the lack of one; a body read as it is sent is held to it
    /// as it goes ([`Message::measure_stream`]).
    ///
    /// `framed` is whether the body goes out at all. A response to `HEAD` and
    /// a 304 may declare the length of what they leave out (RFC 9110 §8.6),
    /// as long as they carry nothing else.
    ///
    /// # Errors
    ///
    /// As [`Fields::check_length`].
    pub fn check_length(&self, framed: bool) -> Result<(), Error> {
        let length = self.body.as_ref().map_or(Some(0), |body| body.len().filter(|_| !body.is_streamed()));

        match length {
            Some(length) if (framed || length > 0) && !self.is_informational() && self.status_code != Some(304) => {
                Fields::check_length(&self.headers, length as u64)
            }
            _ => Ok(()),
        }
    }

    /// Stamps a received message with the connection it arrived on: its
    /// identifier, the peer's address, and what the connection's TLS settled.
    pub fn stamp(&mut self, connection_id: ConnectionID, client: Option<std::net::SocketAddr>, security: Security) {
        self.connection_id = Some(connection_id);
        self.client = client;
        security.apply(self);
    }

    /// Undoes the content coding of a message received by `role`, holding
    /// the decoded body to `max` octets and handing it over in pieces of at
    /// most `piece` (see [`Message::decompress_in_pieces`]).
    ///
    /// Only a user agent decodes on its own. A server leaves a request body
    /// coded, so that a peer cannot make it inflate a small body into a large
    /// one by asking, and whether to decode is the application's call (see
    /// `.docs/security/messages.md`). A proxy leaves a response coded too:
    /// it hands the content on as the origin sent it, since undoing the
    /// coding is a transformation RFC 9110 §7.7 forbids a proxy when the
    /// response says `Cache-Control: no-transform`, and the coding is what
    /// its own client asked for.
    ///
    /// # Errors
    ///
    /// As [`Message::decompress_in_pieces`].
    pub fn decode_received(&mut self, role: Role, max: u64, piece: u64) -> Result<(), Error> {
        if role == Role::UserAgent && self.is_compressed() {
            self.decompress_in_pieces(max, piece)?;
        }

        Ok(())
    }

    /// Brings a streamed body and the message's `Content-Length` into
    /// agreement before a binary version sends the field section, as
    /// [`Fields::measure`] does, and holds the stream to the length settled.
    ///
    /// Asked whether or not the body follows, so that a response to `HEAD`
    /// and a `304` carry the length a `GET` would have been sent; never on a
    /// 1xx or a 204, which RFC 9110 §8.6 forbids it on. A message whose body
    /// is not a [`Body::Stream`] is left alone: an inline body's length is
    /// what is framed. HTTP/1.x decides its framing in `h1::OutboundFraming`
    /// instead, where `Transfer-Encoding` is an alternative to a length.
    ///
    /// # Errors
    ///
    /// As [`Fields::measure`].
    pub fn measure_stream(&mut self) -> Result<(), Error> {
        if matches!(self.status_code, Some(100..=199 | 204)) || !matches!(self.body, Some(Body::Stream(_))) {
            return Ok(());
        }

        let Some(Body::Stream(stream)) = self.body.take() else {
            return Ok(());
        };

        let measured = Fields::measure(&mut self.headers, stream.length());
        self.body = Some(Body::Stream(match measured {
            Ok(Some(length)) => stream.with_length(length),
            Ok(None) => stream,
            Err(error) => return Err(error),
        }));

        Ok(())
    }
}

/// The authority of a URI: a host and, where there is one, a port.
///
/// RFC 3986 §3.2 is the grammar. It is what a `Host` field and an
/// `:authority` pseudo-header carry, and what an authority-form or
/// absolute-form request target names. Every HTTP version reads all of them
/// through here, so that none can be taken for another host by a laxer reader
/// further along, and so that this crate never sends an authority it would
/// refuse to receive.
pub struct Authority;

impl Authority {
    /// Splits `uri-host [ ":" port ]` into the host and the port, or `None`
    /// when `text` is not one.
    ///
    /// The host is a bracketed IPv6 literal, brackets kept, or a non-empty
    /// `reg-name` — which an IPv4 address is too. The port is `*DIGIT`, so it
    /// may be present and empty. `IPvFuture` is refused, since nothing here
    /// could reach one.
    pub fn split(text: &str) -> Option<(&str, Option<&str>)> {
        let (host, port) = match text.strip_prefix('[') {
            Some(rest) => {
                let close = rest.find(']')?;
                let literal = &rest[..close];

                if literal.is_empty() || !literal.bytes().all(|octet| octet.is_ascii_hexdigit() || octet == b':' || octet == b'.') {
                    return None;
                }

                let after = &rest[close + 1..];
                let port = match after.is_empty() {
                    true => None,
                    false => Some(after.strip_prefix(':')?),
                };

                (&text[..close + 2], port)
            }

            None => {
                let (host, port) = match text.rsplit_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (text, None),
                };

                if !Self::is_reg_name(host) {
                    return None;
                }

                (host, port)
            }
        };

        if port.is_some_and(|port| !port.bytes().all(|octet| octet.is_ascii_digit())) {
            return None;
        }

        Some((host, port))
    }

    /// Whether `text` is an authority a `CONNECT` may name: one with a port
    /// from 1 to 65535.
    ///
    /// RFC 9110 §9.3.6, whatever the version: "A server MUST reject a CONNECT
    /// request that targets an empty or invalid port number".
    pub fn is_tunnel_target(text: &str) -> bool {
        Self::split(text).and_then(|(_, port)| port?.parse::<u16>().ok()).is_some_and(|port| port != 0)
    }

    /// Whether `text` is a non-empty `reg-name`: unreserved characters,
    /// sub-delimiters and percent-encoded octets, RFC 3986 §3.2.2.
    ///
    /// Everything that delimits an authority — `/`, `?`, `#`, `@`, `[`, `]`
    /// and `:` — is outside it, and so is every space and control octet.
    pub fn is_reg_name(text: &str) -> bool {
        let octets = text.as_bytes();
        let mut index = 0;

        while let Some(&octet) = octets.get(index) {
            match octet {
                b'%' if octets.get(index + 1).is_some_and(u8::is_ascii_hexdigit) && octets.get(index + 2).is_some_and(u8::is_ascii_hexdigit) => index += 3,
                _ if octet.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&octet) => index += 1,
                _ => return false,
            }
        }

        !octets.is_empty()
    }
}
