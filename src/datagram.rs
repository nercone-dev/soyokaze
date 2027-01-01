//! HTTP Datagrams over a tunnel, in every version (RFC 9297).
//!
//! An exchange that opened a tunnel and agreed to the Capsule Protocol can
//! carry datagrams alongside it: in DATAGRAM capsules on the stream itself,
//! which every version has (RFC 9297 §3.5), and over HTTP/3 also in QUIC
//! DATAGRAM frames that name the stream (§2.1), which are not retransmitted
//! and so suit traffic that would rather be lost than late. [`HTTPDatagrams`]
//! sends and receives both ways, so the code above it — [`crate::connectudp`]
//! — never asks which version it runs over.
//!
//! A datagram may be lost, reordered or duplicated (§5); nothing here tries
//! to stop that. What is bounded is what one stream holds: a datagram longer
//! than [`Limits::max_datagram_size`] is dropped on arrival and refused on
//! sending, and a capsule longer than [`Limits::max_capsule_size`] is skipped
//! without being buffered.

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::capsule::{Capsule, CapsuleReader};
use crate::errors::Error;
use crate::types::{Limits, StreamID};
use crate::versions::connection::{AnyConnection, Transport};

/// The datagrams one tunnel carries; see the module.
///
/// Sending and receiving may go on at once from different tasks: each side
/// holds a lock of its own.
pub struct HTTPDatagrams {
    reading: tokio::sync::Mutex<Reading>,
    writing: tokio::sync::Mutex<Writing>,
    /// Closed once the stream is aborted, to end a write that is waiting on
    /// the peer. It never holds a permit.
    aborted: tokio::sync::Semaphore,
    /// The HTTP/2 connection and stream the tunnel runs over, for
    /// [`HTTPDatagrams::abort`] to reset the stream through.
    h2: Option<(crate::versions::h2::H2Connection, StreamID)>,
    /// The HTTP/3 connection and stream the tunnel runs over: QUIC
    /// datagrams go out on it, and [`HTTPDatagrams::abort`] resets the
    /// stream through it.
    #[cfg(feature = "http3")]
    h3: Option<(crate::versions::h3::H3Connection, StreamID)>,
    /// Whether QUIC DATAGRAM frames are in use: the tunnel runs over
    /// HTTP/3 and both ends sent `SETTINGS_H3_DATAGRAM` of 1 (RFC 9297
    /// §2.1.1).
    #[cfg(feature = "http3")]
    frames: bool,
    /// Whether this end has closed or aborted its side of the stream, after
    /// which no datagram may be sent (RFC 9297 §2.1). Kept here as well as
    /// in the HTTP/3 worker because the stream's end and a datagram reach
    /// the worker by different queues, and the datagram could overtake it.
    closed: std::sync::atomic::AtomicBool,
    max_datagram_size: u64,
}

/// The sending side of [`HTTPDatagrams`].
struct Writing {
    stream: WriteHalf<Box<dyn Transport>>,
    /// What the stream has not taken yet of the capsule being sent.
    ///
    /// Kept here rather than in the send that queued it: one abandoned part
    /// way would leave the peer waiting for the rest of its capsule, and
    /// reading the next one as that.
    capsule: BytesMut,
}

impl Writing {
    /// Writes out what is left of the last capsule. Safe to cancel.
    async fn finish(&mut self) -> std::io::Result<()> {
        while self.capsule.has_remaining() {
            if self.stream.write_buf(&mut self.capsule).await? == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
        }
        self.stream.flush().await
    }
}

/// The receiving side of [`HTTPDatagrams`].
struct Reading {
    stream: ReadHalf<Box<dyn Transport>>,
    capsules: CapsuleReader,
    /// Whether the stream has ended.
    ended: bool,
    /// The QUIC datagrams the HTTP/3 worker hands over for the stream.
    #[cfg(feature = "http3")]
    quic: Option<tokio::sync::mpsc::Receiver<Bytes>>,
    read: Vec<u8>,
}

impl HTTPDatagrams {
    /// How much is read off the stream at once.
    pub const READ_SIZE: usize = 16 * 1024;

    /// Datagrams over the tunnel `transport` is, as
    /// [`AnyConnection::into_transport`] or [`AnyConnection::open_tunnel`]
    /// handed it back, `buffered` being the octets HTTP/1.1 read past the
    /// field section.
    ///
    /// `shared` is another handle on the connection the tunnel came from,
    /// from [`AnyConnection::share`], and `stream_id` the tunnel's stream:
    /// over HTTP/3 they let datagrams travel in QUIC DATAGRAM frames too.
    /// Over any other version, or without them, only capsules are used.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when an HTTP/3 connection has gone, and
    /// [`Error::Timeout`] when its peer has not sent the SETTINGS every HTTP/3
    /// connection opens with (RFC 9114 §6.2.1) within
    /// [`Limits::handshake_timeout`].
    pub async fn open(
        transport: Box<dyn Transport>,
        buffered: Option<crate::versions::common::Buffer>,
        shared: Option<AnyConnection>,
        stream_id: Option<StreamID>,
        limits: &Limits,
    ) -> Result<Self, Error> {
        let mut capsules = CapsuleReader::new(limits.max_capsule_size);
        if let Some(buffered) = buffered {
            capsules.feed(buffered.as_slice());
        }

        let (stream, writer) = tokio::io::split(transport);

        let mut h2 = None;
        #[cfg(feature = "http3")]
        let (mut h3, mut receiver, mut frames) = (None, None, false);
        match (shared, stream_id) {
            (Some(AnyConnection::H2(connection)), Some(stream_id)) => h2 = Some((connection, stream_id)),
            #[cfg(feature = "http3")]
            (Some(AnyConnection::H3(connection)), Some(stream_id)) => {
                receiver = Some(connection.datagrams(stream_id).await?);
                let settings = crate::helpers::sync::Timeout::within(limits.handshake_timeout, connection.settings_remote()).await??;
                frames = connection.settings_local().h3_datagram && settings.h3_datagram;
                h3 = Some((connection, stream_id));
            }
            _ => {}
        }

        Ok(Self {
            reading: tokio::sync::Mutex::new(Reading {
                stream,
                capsules,
                ended: false,
                #[cfg(feature = "http3")]
                quic: receiver,
                read: vec![0; Self::READ_SIZE],
            }),
            writing: tokio::sync::Mutex::new(Writing { stream: writer, capsule: BytesMut::new() }),
            aborted: tokio::sync::Semaphore::new(0),
            h2,
            #[cfg(feature = "http3")]
            h3,
            #[cfg(feature = "http3")]
            frames,
            closed: std::sync::atomic::AtomicBool::new(false),
            max_datagram_size: limits.max_datagram_size,
        })
    }

    /// Whether datagrams can travel outside the stream, in QUIC DATAGRAM
    /// frames: the tunnel runs over HTTP/3, and both ends allowed HTTP/3
    /// Datagrams.
    pub fn unreliable(&self) -> bool {
        #[cfg(feature = "http3")]
        return self.frames;
        #[cfg(not(feature = "http3"))]
        false
    }

    /// Sends one datagram.
    ///
    /// Over HTTP/3 it goes in a QUIC DATAGRAM frame when the peer allows
    /// them and it fits a packet, and may then be dropped on the way, as §5
    /// allows; otherwise in a DATAGRAM capsule on the stream, which arrives.
    ///
    /// Safe to cancel: a capsule the stream has taken part of is finished by
    /// whatever is sent next, or by [`HTTPDatagrams::close`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a payload longer than
    /// [`Limits::max_datagram_size`]; [`Error::Closed`] once this end's side
    /// of the stream is no longer open — after [`HTTPDatagrams::close`] or
    /// [`HTTPDatagrams::abort`], or, over HTTP/3, once the stream is reset
    /// or the peer has stopped it — since an HTTP Datagram MUST NOT be sent
    /// then (RFC 9297 §2.1); and [`Error::IO`] when the tunnel has failed.
    pub async fn send(&self, payload: Bytes) -> Result<(), Error> {
        self.check(&payload)?;
        if self.send_frame(&payload).await? {
            return Ok(());
        }
        self.send_capsule(payload).await
    }

    /// Sends one datagram, as [`HTTPDatagrams::send`] does, except that one
    /// that does not fit is dropped: one longer than
    /// [`Limits::max_datagram_size`], and, when QUIC DATAGRAM frames are in
    /// use ([`HTTPDatagrams::unreliable`]), one that does not fit a frame,
    /// rather than sending it in a capsule. It is what a UDP proxy owes the
    /// payloads it relays from its target (RFC 9298 §6.1), which chooses
    /// their length and must not be able to fail the tunnel with one. Returns
    /// whether it was sent.
    ///
    /// # Errors
    ///
    /// As [`HTTPDatagrams::send`], but never [`Error::Invalid`].
    pub async fn send_or_drop(&self, payload: Bytes) -> Result<bool, Error> {
        match self.check(&payload) {
            Err(Error::Invalid(_)) => return Ok(false),
            checked => checked?,
        }
        if self.send_frame(&payload).await? {
            return Ok(true);
        }
        if self.unreliable() {
            return Ok(false);
        }
        self.send_capsule(payload).await?;
        Ok(true)
    }

    /// Refuses a payload longer than [`Limits::max_datagram_size`], and any
    /// once this end has closed its side.
    fn check(&self, payload: &Bytes) -> Result<(), Error> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if payload.len() as u64 > self.max_datagram_size {
            return Err(Error::Invalid(format!("a datagram of {} octets is longer than {}", payload.len(), self.max_datagram_size)));
        }
        Ok(())
    }

    /// Sends `payload` in a QUIC DATAGRAM frame, returning whether it went
    /// that way; see [`H3Connection::send_datagram`].
    ///
    /// [`H3Connection::send_datagram`]: crate::versions::h3::H3Connection::send_datagram
    async fn send_frame(&self, payload: &Bytes) -> Result<bool, Error> {
        #[cfg(feature = "http3")]
        if let Some((connection, stream_id)) = &self.h3
            && self.frames
        {
            return connection.send_datagram(*stream_id, payload.clone()).await;
        }
        let _ = payload;
        Ok(false)
    }

    /// Sends `payload` in a DATAGRAM capsule on the stream.
    async fn send_capsule(&self, payload: Bytes) -> Result<(), Error> {
        self.unless_aborted(async {
            let mut writing = self.writing.lock().await;
            if !writing.capsule.is_empty() {
                writing.finish().await?;
            }
            Capsule::datagram(payload).encode_into(&mut writing.capsule)?;
            Ok(writing.finish().await?)
        })
        .await
    }

    /// Runs `write` until the stream is aborted, which ends it with
    /// [`Error::Closed`].
    async fn unless_aborted(&self, write: impl Future<Output = Result<(), Error>>) -> Result<(), Error> {
        tokio::select! {
            biased;
            written = write => written,
            _ = self.aborted.acquire() => Err(Error::Closed),
        }
    }

    /// The next datagram, by whichever way it came, or `None` once the
    /// tunnel's stream has ended.
    ///
    /// Capsules of a type other than DATAGRAM are dropped, as RFC 9297 §3.2
    /// requires of unknown ones, and so are datagrams longer than
    /// [`Limits::max_datagram_size`] and capsules of any type longer than
    /// [`Limits::max_capsule_size`] (§3.5). Safe to cancel: nothing taken off
    /// the stream is lost when the wait is abandoned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a stream that ends inside a capsule,
    /// and [`Error::IO`] when the tunnel has failed.
    pub async fn receive(&self) -> Result<Option<Bytes>, Error> {
        let mut reading = self.reading.lock().await;
        let Reading {
            stream,
            capsules,
            ended,
            read,
            #[cfg(feature = "http3")]
            quic,
        } = &mut *reading;

        loop {
            loop {
                let capsule = match capsules.next_capsule() {
                    Ok(Some(capsule)) => capsule,
                    Ok(None) => break,
                    // Too long to hold: the reader skips it.
                    Err(Error::Limit(_)) => continue,
                    Err(error) => return Err(error),
                };
                if capsule.kind == Capsule::DATAGRAM && capsule.value.len() as u64 <= self.max_datagram_size {
                    return Ok(Some(capsule.value));
                }
            }

            if *ended {
                capsules.finish()?;
                return Ok(None);
            }

            #[cfg(feature = "http3")]
            if let Some(receiver) = quic.as_mut() {
                tokio::select! {
                    read_len = stream.read(read) => match read_len? {
                        0 => *ended = true,
                        len => capsules.feed(&read[..len]),
                    },
                    datagram = receiver.recv() => match datagram {
                        Some(datagram) => return Ok(Some(datagram)),
                        None => *quic = None,
                    },
                }
                continue;
            }

            match stream.read(read).await? {
                0 => *ended = true,
                len => capsules.feed(&read[..len]),
            }
        }
    }

    /// Aborts the tunnel's stream, for a peer that broke the rules of what
    /// it carries: resets it with `PROTOCOL_ERROR` over HTTP/2 and
    /// `H3_DATAGRAM_ERROR` over HTTP/3 (RFC 9297 §5.2), and over HTTP/1.1,
    /// where the connection is the stream, shuts the connection down.
    /// Nothing is reported: the stream is gone either way. It waits for no
    /// peer: a send that does is ended with [`Error::Closed`].
    pub async fn abort(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::Release);
        self.aborted.close();
        if let Some((connection, stream_id)) = &self.h2 {
            return connection.reset(*stream_id, crate::versions::h2::Code::PROTOCOL_ERROR).await;
        }
        #[cfg(feature = "http3")]
        if let Some((connection, stream_id)) = &self.h3 {
            return connection.reset(*stream_id, crate::versions::h3::Code::DATAGRAM_ERROR).await;
        }
        // Tried once, not waited for: a peer that reads nothing would hold up
        // whatever a secure transport has to say before it closes.
        let mut writing = self.writing.lock().await;
        std::future::poll_fn(|context| {
            let _ = std::pin::Pin::new(&mut writing.stream).poll_shutdown(context);
            std::task::Poll::Ready(())
        })
        .await;
    }

    /// Ends the tunnel's stream in this direction, telling the peer no more
    /// datagrams will come.
    ///
    /// A capsule the stream has taken part of is finished first, which waits
    /// on the peer to read; [`HTTPDatagrams::abort`] does not wait.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the tunnel has failed, and
    /// [`Error::Closed`] when it is aborted meanwhile.
    pub async fn close(&self) -> Result<(), Error> {
        self.closed.store(true, std::sync::atomic::Ordering::Release);
        self.unless_aborted(async {
            let mut writing = self.writing.lock().await;
            writing.finish().await?;
            Ok(writing.stream.shutdown().await?)
        })
        .await
    }
}
