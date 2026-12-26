//! What a connection is, before any version makes it concrete.
//!
//! [`Connection`] is the trait the whole crate is written against: send a
//! [`Message`], receive one, close. [`H1Connection`], [`H2Connection`] and
//! [`H3Connection`] all implement it, and [`AnyConnection`] is the one of them
//! that was actually negotiated, so a caller that never names a version works
//! unchanged over all three. [`Stream`] is the same idea for one stream within
//! a multiplexed connection, and [`Transport`] is anything a connection can be
//! carried over.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::errors::Error;
use crate::types::{ConnectionID, Message, Role, StreamID, Version};
use crate::tls::Security;
use crate::versions::{h1::H1Connection, h2::H2Connection};
#[cfg(feature = "http3")]
use crate::versions::h3::H3Connection;

/// What every HTTP connection can do, whichever version it speaks.
///
/// Write against this rather than a version-specific connection wherever
/// there is a choice: the three implementations are meant to be drop-in
/// replacements for one another, and code that names one of them directly
/// gives that up.
///
/// On a server, a response must carry the [`Message::stream_id`] of the
/// request it answers, or HTTP/2 and HTTP/3 will not be able to match the two.
#[allow(async_fn_in_trait)]
pub trait Connection {
    /// The version being spoken.
    fn version(&self) -> Version;
    /// Which end of the connection this is.
    fn role(&self) -> Role;
    /// The connection's identifier.
    fn id(&self) -> ConnectionID;

    /// Whether another message may be exchanged over this connection.
    ///
    /// HTTP/1.x answers no when the peer asked to close or the connection is
    /// being wound down; HTTP/2 and HTTP/3 once the connection has closed or
    /// the peer's GOAWAY has stopped new streams.
    fn reusable(&self) -> bool {
        true
    }

    /// What the transport underneath this connection turned out to be.
    ///
    /// Every message the connection receives is stamped with these, which is
    /// where [`Message::security`] comes from. A connection over a plaintext
    /// transport reports [`Security::default`].
    ///
    /// [`Message::security`]: crate::types::Message::security
    fn security(&self) -> Security {
        Security::default()
    }

    /// The address the peer connected from, when there is one.
    ///
    /// Every request the connection receives is stamped with it, which is
    /// where [`Message::client`] comes from. A client connection has nothing
    /// to report, and neither has one over a Unix socket, whose accepted
    /// address names nothing.
    ///
    /// [`Message::client`]: crate::types::Message::client
    fn client(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Sends a message.
    ///
    /// # Errors
    ///
    /// Any [`Error`]; [`Error::Timeout`] once [`Limits::send_timeout`] passes.
    ///
    /// [`Limits::send_timeout`]: crate::types::Limits::send_timeout
    async fn send(&mut self, message: Message) -> Result<(), Error>;
    /// Receives the next message.
    ///
    /// A receive dropped before it finishes — by a `select!`, or a timeout
    /// around it — may have consumed part of a message. Over HTTP/1.x the
    /// connection is then fit only to be closed: [`Connection::reusable`]
    /// says so and later receives fail with [`Error::Closed`].
    ///
    /// # Errors
    ///
    /// Any [`Error`]; [`Error::Closed`] when the peer is done, and
    /// [`Error::Timeout`] once [`Limits::receive_timeout`] passes.
    ///
    /// [`Limits::receive_timeout`]: crate::types::Limits::receive_timeout
    async fn receive(&mut self) -> Result<Message, Error>;

    /// Shuts the connection down, telling the peer where that is possible.
    ///
    /// Failures are swallowed: there is nothing left to report them to.
    async fn close(&mut self);
}

/// What every stream within a multiplexed connection can do.
#[allow(async_fn_in_trait)]
pub trait Stream {
    /// The stream's identifier.
    fn id(&self) -> StreamID;

    /// Abandons the stream with a protocol error code.
    async fn reset(&mut self, code: u64);
}

/// Anything a connection can be carried over.
///
/// Blanket-implemented, so a TCP stream, a Unix socket, a TLS stream and an
/// in-memory duplex all qualify without saying so.
pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}

/// A connection of whichever version was negotiated.
///
/// This is what [`Client::connect`] and a server's accept loop hand back, and
/// it implements [`Connection`] by forwarding, so a caller need never open it
/// up. Match on it only where the version genuinely changes what to do — as
/// [`AnyConnection::accept_websocket`] does, since the WebSocket handshake
/// really is three different exchanges.
///
/// [`Client::connect`]: crate::api::client::Client::connect
/// [`AnyConnection::accept_websocket`]: crate::websocket
#[allow(clippy::large_enum_variant)]
pub enum AnyConnection {
    /// An HTTP/1.0 or HTTP/1.1 connection.
    H1(H1Connection<Box<dyn Transport>>),
    /// An HTTP/2 connection.
    H2(H2Connection),
    /// An HTTP/3 connection.
    #[cfg(feature = "http3")]
    H3(H3Connection),
}

impl AnyConnection {
    /// Sends `response` as the answer to `request`: in this connection's
    /// version, and on the request's stream, which is how HTTP/2 and HTTP/3
    /// match a response to its request. What a server that drives a
    /// connection itself (`Handler::on_connection`) answers each request
    /// with.
    ///
    /// # Errors
    ///
    /// As [`Connection::send`].
    pub async fn respond(&mut self, request: &Message, response: impl Into<Message>) -> Result<(), Error> {
        let mut response = response.into();
        response.version = self.version();
        response.stream_id = request.stream_id;
        self.send(response).await
    }

    /// Whether a connection that has sat unused is still fit to carry a
    /// request: [`H1Connection::quiet`] for HTTP/1.x, which has to look at
    /// the transport to know, and [`Connection::reusable`] for HTTP/2 and
    /// HTTP/3, whose drivers read the transport all along.
    ///
    /// [`H1Connection::quiet`]: crate::versions::h1::H1Connection::quiet
    pub fn quiet(&mut self) -> bool {
        match self {
            Self::H1(connection) => connection.quiet(),
            Self::H2(connection) => connection.reusable(),
            #[cfg(feature = "http3")]
            Self::H3(connection) => connection.reusable(),
        }
    }

    /// Waits until the connection could carry another exchange as far as
    /// the last one is concerned.
    ///
    /// HTTP/1.x carries one message at a time, and a response body still
    /// arriving holds the connection's read half until it ends — whole, or
    /// cut short, or let go of by its reader. This waits for that; check
    /// [`Connection::reusable`] after it. HTTP/2 and HTTP/3 carry each body
    /// on a stream of its own, so for them there is nothing to wait for.
    pub async fn settle(&mut self) {
        if let Self::H1(connection) = self {
            let _ = connection.reclaim().await;
        }
    }

    /// Finishes with the body of `request`, which is about to be accepted
    /// for another protocol, before the answer that says so goes out.
    ///
    /// Over HTTP/1.x the new protocol begins where the request ends (RFC 9110
    /// §7.8), so a body still arriving is taken off `request` and read past,
    /// within the ceilings of [`H1Input::feed`]. Over HTTP/2 and HTTP/3 the
    /// body is where the tunnel's octets come from, and nothing is done.
    ///
    /// [`H1Input::feed`]: crate::versions::h1::H1Input::feed
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the body could not be read to its end,
    /// so that no telling is left of where the new protocol begins.
    pub async fn finish_request(&mut self, request: &mut Message) -> Result<(), Error> {
        if let Self::H1(connection) = self {
            drop(request.body.take_if(|body| matches!(body, crate::types::Body::Stream(_))));
            connection.recover().await?;
        }

        Ok(())
    }

    /// Hands back the byte stream underneath one exchange, for a protocol
    /// that takes the exchange over — a `CONNECT` tunnel, or a WebSocket.
    ///
    /// `message` is the one whose field section opened the tunnel on this end
    /// — the request on a server, the response on a client — and its body,
    /// if it has one, is where the tunnel's inbound octets come from. The
    /// body is taken off it.
    ///
    /// This is the one operation whose shape genuinely differs by version, so
    /// it is settled here rather than at every call site: HTTP/1.x gives up
    /// its whole transport along with whatever it had already buffered, while
    /// HTTP/2 and HTTP/3 give up one stream and carry on with the rest. A
    /// caller gets a [`Transport`] and, where there is one, the octets that
    /// must be replayed before reading from it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when a multiplexed version is given a
    /// message that names no stream, and otherwise as the version's own
    /// tunnel.
    pub fn into_transport(self, message: &mut Message) -> Result<(Box<dyn Transport>, Option<crate::versions::common::Buffer>), Error> {
        let stream_id = message.stream_id.ok_or_else(|| Error::Protocol("a multiplexed version needs the stream to tunnel".into()));
        let inbound = match message.body.take() {
            Some(crate::types::Body::Stream(stream)) => stream.into_incoming().ok(),
            _ => None,
        };

        match self {
            Self::H1(connection) => {
                let (transport, buffer) = connection.upgrade()?;
                Ok((transport, Some(buffer)))
            }
            Self::H2(connection) => Ok((Box::new(connection.tunnel(stream_id?, inbound)), None)),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Ok((Box::new(connection.tunnel(stream_id?)?), None)),
        }
    }

    /// Another handle on the same connection, for a version whose streams
    /// can be used from several tasks at once.
    ///
    /// `Some` for HTTP/2 and HTTP/3, where every handle sends and receives on
    /// the one connection; `None` for HTTP/1.x, which carries one exchange at
    /// a time.
    pub fn share(&self) -> Option<Self> {
        match self {
            Self::H1(_) => None,
            Self::H2(connection) => Some(Self::H2(connection.clone())),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Some(Self::H3(connection.clone())),
        }
    }

    /// How many streams the peer may have open at once, as this end
    /// advertised it ([`Limits::max_concurrent_streams`]).
    ///
    /// `None` for HTTP/1.x, which has no streams.
    ///
    /// [`Limits::max_concurrent_streams`]: crate::types::Limits::max_concurrent_streams
    pub fn max_concurrent_streams(&self) -> Option<u32> {
        match self {
            Self::H1(_) => None,
            Self::H2(connection) => Some(connection.limits().max_concurrent_streams),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Some(connection.limits().max_concurrent_streams),
        }
    }

    /// The response that will go out in place of `response`: over HTTP/1.x
    /// what [`H1Connection::owed`] makes of it, and otherwise itself.
    pub fn owed(&mut self, response: Message) -> Message {
        match self {
            Self::H1(connection) => connection.owed(response),
            Self::H2(_) => response,
            #[cfg(feature = "http3")]
            Self::H3(_) => response,
        }
    }

    /// Whether `other` is a handle on the same connection as this one, as
    /// [`AnyConnection::share`] makes them.
    ///
    /// Answered for HTTP/2 only; HTTP/1.x has no second handle, and an
    /// HTTP/3 handle is never taken for another's, so `false` there.
    pub fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::H2(one), Self::H2(other)) => one.same(other),
            _ => false,
        }
    }

    /// A guard that resets `stream_id` if it is dropped before being
    /// disarmed, for whoever answers that stream on a task of its own: a
    /// task that ends without answering — it panicked, or was aborted —
    /// still ends the stream, rather than leave the peer waiting on it.
    ///
    /// `None` for HTTP/1.x, which has no streams to reset.
    pub fn guard(&self, stream_id: StreamID) -> Option<StreamGuard> {
        match self {
            Self::H1(_) => None,
            Self::H2(connection) => Some(StreamGuard::H2(connection.abandon(stream_id))),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Some(StreamGuard::H3(connection.abandon(stream_id))),
        }
    }

    /// Sends a request and returns its final response.
    ///
    /// On a version that multiplexes, the request goes out on a stream of its
    /// own and only what arrives on that stream answers it, so several
    /// requests can be in flight on one connection from as many tasks.
    /// Informational (1xx) responses are read past, but no more than
    /// `max_interim` of them over HTTP/1.x (HTTP/2 and HTTP/3 charge each
    /// to the connection's idle budget instead); the first
    /// [`Message::MAX_INFORMATIONAL`] are handed back with the final one, as
    /// [`Message::informational`], so a `103 Early Hints` reaches the
    /// caller.
    ///
    /// Those same ones are also posted, as each arrives, to the request's
    /// [`Message::interim`] when it has one ([`Interim::post`]), so a caller
    /// can act on a `103 Early Hints` before the final response — and a
    /// proxy pass it on then, as RFC 9110 §15.2 asks. Nothing waits for
    /// them to be taken; a `101`, which only an upgrade answers with, is
    /// not posted.
    ///
    /// [`Interim::post`]: crate::types::Interim::post
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the server sends more interim responses
    /// than allowed, and otherwise any [`Error`] the connection raises. After
    /// an error on HTTP/1.x the exchange is left unfinished, and what the
    /// connection reads next may belong to it; close the connection rather
    /// than send another request over it.
    pub async fn request(&mut self, request: Message, max_interim: u32) -> Result<Message, Error> {
        match self {
            Self::H2(connection) => return connection.request(request).await,
            #[cfg(feature = "http3")]
            Self::H3(connection) => return connection.request(request).await,
            Self::H1(_) => {}
        }

        let stream = request.stream_id;
        let delivery = request.interim.clone().filter(|_| request.is_request());
        self.send(request).await?;

        let mut interim: u32 = 0;
        let mut informational = Vec::new();

        loop {
            let received = match self.receive().await {
                Ok(response) => Some(response),
                Err(Error::Stream { id, .. }) if stream.is_some_and(|ours| ours != id) => None,
                Err(error) => return Err(error),
            };

            let ours = received.filter(|response| stream.is_none() || response.stream_id.is_none() || response.stream_id == stream);

            match ours {
                Some(mut response) if !response.is_informational() => {
                    response.informational = informational;
                    return Ok(response);
                }
                Some(response) if informational.len() < Message::MAX_INFORMATIONAL => {
                    if let Some(delivery) = &delivery {
                        delivery.post_message(&response);
                    }
                    informational.push(response);
                }
                Some(_) | None => {}
            }

            interim += 1;
            if interim > max_interim {
                return Err(Error::Limit(format!("the server sent more than {max_interim} interim responses without a final one")));
            }
        }
    }

    /// Changes where a stream stands in line (RFC 9218).
    ///
    /// On a client this tells the server, in a PRIORITY_UPDATE frame, the
    /// new priority for the response on `stream_id` — the
    /// [`Message::stream_id`] of a request sent or of its response, while
    /// the body is still arriving. On a server it reorders the response on
    /// `stream_id` itself (RFC 9218 §8). Returns whether anything changed or
    /// was sent: not for a stream that has finished, nor for an HTTP/2
    /// server that did not take up the scheme (§2.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for HTTP/1.x, which carries one response
    /// at a time and has nothing to reorder, and otherwise as
    /// [`H2Connection::prioritize`] and [`H3Connection::prioritize`].
    ///
    /// [`Message::stream_id`]: crate::types::Message::stream_id
    pub async fn prioritize(&self, stream_id: StreamID, priority: crate::priority::Priority) -> Result<bool, Error> {
        match self {
            Self::H1(_) => Err(Error::Version("HTTP/1.x has no streams to prioritize".into())),
            Self::H2(connection) => connection.prioritize(stream_id, priority).await,
            #[cfg(feature = "http3")]
            Self::H3(connection) => connection.prioritize(stream_id, priority).await,
        }
    }

    /// Waits until the peer has allowed the extended `CONNECT` of RFC 8441
    /// (HTTP/2) and RFC 9220 (HTTP/3), for up to `within` seconds (zero waits
    /// for as long as it takes).
    ///
    /// Both RFCs forbid a client to send a request carrying `:protocol` until
    /// it has received the server's `SETTINGS_ENABLE_CONNECT_PROTOCOL` of 1
    /// (RFC 8441 §3 and §4, RFC 9220 §3): a server that does not support it
    /// would read the request as malformed. The server's SETTINGS may not
    /// have arrived yet when a client opens, so this waits for them rather
    /// than reading the defaults, under which the answer is always no.
    ///
    /// Both versions publish the peer's SETTINGS as they arrive, so the wait
    /// ends the moment they do.
    ///
    /// The future holds the HTTP/2 or HTTP/3 connection rather than this
    /// enum, which is not `Sync` because an HTTP/1.x transport need not be,
    /// so that it is `Send` and can be awaited on a task of its own.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the server's SETTINGS do not allow
    /// extended `CONNECT`, [`Error::Timeout`] when they have not arrived
    /// within `within` seconds, [`Error::Version`] for HTTP/1.x, which has no
    /// extended `CONNECT`, and [`Error::Closed`] when the connection has gone.
    pub fn extended_connect(&self, within: f64) -> impl Future<Output = Result<(), Error>> + Send {
        let allowed: std::pin::Pin<Box<dyn Future<Output = Result<bool, Error>> + Send + '_>> = match self {
            Self::H1(_) => Box::pin(std::future::ready(Err(Error::Version("HTTP/1.x has no extended CONNECT".into())))),
            Self::H2(connection) => Box::pin(async move { Ok(connection.settings_remote().await?.enable_connect_protocol) }),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Box::pin(async move { Ok(connection.settings_remote().await?.enable_connect_protocol) }),
        };

        async move {
            if crate::helpers::sync::Timeout::within(within, allowed).await?? {
                Ok(())
            } else {
                Err(Error::Protocol("the server has not allowed extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL)".into()))
            }
        }
    }

    /// Attaches what the TLS handshake settled, for a caller holding a
    /// connection that has already been negotiated.
    ///
    /// An HTTP/3 connection is left alone: QUIC carries its own TLS, so the
    /// session already knows what it is running over and there is nothing for
    /// an outside handshake to tell it.
    pub fn with_security(self, security: Security) -> Self {
        match self {
            Self::H1(connection) => Self::H1(connection.with_security(security)),
            Self::H2(connection) => Self::H2(connection.with_security(security)),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Self::H3(connection),
        }
    }

    /// Attaches the finalisation applied to requests on the way out, in
    /// place of the one the connection was built with; see
    /// [`RequestFinalizer`].
    ///
    /// [`RequestFinalizer`]: crate::finalizer::RequestFinalizer
    pub fn with_request_finalizer(self, finalizer: crate::finalizer::RequestFinalizer) -> Self {
        match self {
            Self::H1(connection) => Self::H1(connection.with_request_finalizer(finalizer)),
            Self::H2(connection) => Self::H2(connection.with_request_finalizer(finalizer)),
            #[cfg(feature = "http3")]
            Self::H3(connection) => Self::H3(connection.with_request_finalizer(finalizer)),
        }
    }
}

/// Forwards methods through whichever connection [`AnyConnection`] is holding.
///
/// The three versions are drop-in replacements for one another, so the enum
/// does nothing but pick one and pass the call along. Written out by hand that
/// is one arm per version per method — a table to edit in nine places to add a
/// version, and where a single missed arm is a silent difference in behaviour
/// between versions. Generated, a new version is the enum variant and the two
/// arms below, and every method follows.
///
/// Dispatch stays static: this expands to the same match a hand-written
/// forward would, so nothing is boxed and no future is allocated on the way
/// through. That is why [`Connection`] is not made object-safe instead —
/// `send` and `receive` are the hottest paths in the crate, and a
/// `Pin<Box<dyn Future>>` per message is a cost the enum does not pay.
macro_rules! forward {
    (
        $(fn $name:ident(&self) -> $ret:ty;)*
        $(async fn $sent:ident(&mut self $(, $arg:ident: $ty:ty)*) $(-> $sent_ret:ty)?;)*
    ) => {
        $(
            fn $name(&self) -> $ret {
                match self {
                    Self::H1(connection) => connection.$name(),
                    Self::H2(connection) => connection.$name(),
                    #[cfg(feature = "http3")]
                    Self::H3(connection) => connection.$name(),
                }
            }
        )*
        $(
            async fn $sent(&mut self $(, $arg: $ty)*) $(-> $sent_ret)? {
                match self {
                    Self::H1(connection) => connection.$sent($($arg),*).await,
                    Self::H2(connection) => connection.$sent($($arg),*).await,
                    #[cfg(feature = "http3")]
                    Self::H3(connection) => connection.$sent($($arg),*).await,
                }
            }
        )*
    };
}

/// What [`AnyConnection::guard`] hands out: a stream reset when this is
/// dropped, unless it was disarmed.
pub enum StreamGuard {
    /// An HTTP/2 stream.
    H2(crate::helpers::sync::SendOnDrop<crate::versions::h2::Command, StreamID>),
    /// An HTTP/3 stream.
    #[cfg(feature = "http3")]
    H3(crate::helpers::sync::SendOnDrop<crate::versions::h3::H3Command, (StreamID, u64)>),
}

impl StreamGuard {
    /// Leaves the stream alone when this is dropped.
    pub fn disarm(&mut self) {
        match self {
            Self::H2(guard) => guard.disarm(),
            #[cfg(feature = "http3")]
            Self::H3(guard) => guard.disarm(),
        }
    }
}

impl Connection for AnyConnection {
    forward! {
        fn version(&self) -> Version;
        fn role(&self) -> Role;
        fn id(&self) -> ConnectionID;
        fn reusable(&self) -> bool;
        fn security(&self) -> Security;
        fn client(&self) -> Option<std::net::SocketAddr>;

        async fn send(&mut self, message: Message) -> Result<(), Error>;
        async fn receive(&mut self) -> Result<Message, Error>;
        async fn close(&mut self);
    }
}
