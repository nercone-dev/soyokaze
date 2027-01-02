//! Dialling an origin and issuing requests.
//!
//! [`Client`] is the entry point. Build one with [`Client::new`] from a
//! [`ClientConfig`] — or [`Client::default`] to take every default — then use
//! [`Client::get`] and friends for one-off requests, or [`Client::connect`]
//! when the connection itself is wanted — to pipeline over it, multiplex
//! several streams, or hold it open.
//!
//! Which HTTP version is used follows from where the connection goes: a QUIC
//! port carries HTTP/3, and a TLS handshake negotiates between HTTP/2 and
//! HTTP/1.1 by ALPN. A plaintext connection cannot negotiate, so it takes the
//! version [`ClientConfig::versions`] pinned or HTTP/1.1.
//!
//! A client keeps a [`CookieJar`] and an [`HSTSStore`] unless told not to, and
//! both are consulted by [`Client::send`] and updated from what comes back.
//! It also remembers, per origin, the TLS sessions it may resume
//! ([`SessionCache`]), the HTTP/3 alternatives servers advertise
//! ([`AltSvcCache`]), and the authentication it answered a challenge with.
//!
//! [`SessionCache`]: crate::tls::SessionCache
//! [`AltSvcCache`]: crate::altsvc::AltSvcCache

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(feature = "tls")]
use boring::ssl::SslConnector;
#[cfg(feature = "http3")]
use boring::x509::store::X509Store;
use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::net::UnixStream;

use crate::altsvc::{AltService, AltSvc, AltSvcCache, AltSvcLimits};
use crate::api::common::VERSIONS;
use crate::api::pool::{Pool, PoolLimits};
use crate::auth::{Challenge, Credentials, Digest};
use crate::cookies::CookieJar;
use crate::helpers::sync;
use crate::helpers::sync::Lock;
use crate::helpers::text::Text;
use crate::hsts::HSTSStore;
use crate::proxy::{NoProxy, Proxy, ProxyEnvironment, ProxyScheme, ProxyTunnel};
#[cfg(feature = "tls")]
use crate::tls::{Security, TLSStream};
use crate::tls::{SessionCache, SessionTicket};
#[cfg(feature = "tls")]
use crate::types::ALPN;
use crate::types::{Body, ConnectionID, Headers, Limits, Message, Method, Port, Request, Response, Role, TransportKind, URL, Version};
use crate::versions::common::Error;
use crate::versions::connection::{AnyConnection, Connection, Transport};
use crate::versions::h1::H1Connection;
use crate::versions::h2::H2Connection;
#[cfg(feature = "http3")]
use crate::versions::h3::{H3Connection, H3Session};
#[cfg(feature = "http3")]
use crate::versions::negotiation::ALPNCheckedApplication;
#[cfg(feature = "http3")]
use crate::versions::quic;
use crate::websocket::{WebSocketConnection, WebSocketOptions};

/// How a [`Client`] is configured.
///
/// Every field has a working default: every supported version offered, TLS on,
/// cookies kept, HSTS remembered, and the platform trust store.
#[derive(Clone)]
pub struct ClientConfig {
    /// The versions to offer, in the order they are preferred.
    ///
    /// Exactly one entry pins the version instead of negotiating one, and
    /// [`Version::V3_0`] alone makes [`Client::open`] dial QUIC rather than
    /// TCP.
    pub versions: Vec<Version>,

    /// The limits every connection this client makes will hold itself to.
    pub limits: ClientLimits,

    /// Whether [`Client::connect`] wraps a stream transport in TLS.
    ///
    /// This does not affect [`Client::open`] and [`Client::send`], which
    /// decide from the URL's scheme.
    pub secure: bool,

    /// The certificates to trust instead of the platform store.
    ///
    /// Each entry is DER or PEM, so a whole bundle of roots may be one entry.
    /// An empty list trusts nothing, and is refused with [`Error::TLS`] when
    /// a secure connection is dialled rather than read as the platform store.
    pub roots: Option<Vec<Vec<u8>>>,

    /// The TLS details every context is built with: cipher suites, groups,
    /// signature algorithms, session tickets, early data and certificate
    /// compression.
    pub tls: crate::tls::TLSConfig,

    /// The ECH configuration list to use when dialling each host.
    ///
    /// A host of `*` applies wherever no exact entry matches. Each list is
    /// what [`ECHKeys::config_list`] produces.
    ///
    /// [`ECHKeys::config_list`]: crate::tls::ECHKeys::config_list
    pub ech: std::collections::HashMap<String, Vec<u8>>,

    /// Whether to keep a [`CookieJar`] across requests.
    pub cookies: bool,

    /// Whether to keep an [`HSTSStore`] across requests.
    pub hsts: bool,

    /// How many interim responses [`Client::request`] reads past before it
    /// gives up on a final one.
    ///
    /// Informational (1xx) responses are counted, and so is anything that
    /// arrives for a stream other than the request's. Each one restarts the
    /// connection's receive timeout, so without a ceiling a server that keeps
    /// sending `100 Continue` holds the request open forever.
    pub max_informational_responses: u32,

    /// In seconds, how long [`Client::request`] may take as a whole, from
    /// sending the request to the final response's head. A body is read
    /// after that, held to the per-read timeouts and to
    /// [`ClientConfig::total_timeout`].
    /// [`ClientConfig::REQUEST_TIMEOUT`] (5 minutes) by default; zero waits
    /// forever. [`RequestOptions::timeout`] overrides it for one request.
    ///
    /// The per-read timeouts in [`ClientLimits::message`] bound each step;
    /// this bounds their sum.
    pub request_timeout: f64,

    /// In seconds, how long [`Client::send`] may take from sending the
    /// request to the last octet of the response body, redirects included.
    /// Zero, the default, sets no such bound; [`RequestOptions::total_timeout`]
    /// overrides it for one request.
    ///
    /// The response is handed back once its head arrives, and its body is
    /// read after that, so the part of this left over when the head arrives
    /// becomes the body's deadline ([`BodyStream::deadline`]): a read made
    /// after it fails with [`Error::Timeout`]. Unbounded by default because
    /// no one length suits every body — a download of gigabytes and a
    /// stream of server-sent events are both legitimate; a caller that
    /// knows what it fetches sets one.
    ///
    /// [`BodyStream::deadline`]: crate::types::BodyStream::deadline
    pub total_timeout: f64,

    /// In seconds, how long a dial waits on one address before it also tries
    /// the next — RFC 8305's "Connection Attempt Delay".
    ///
    /// A host that resolves to several addresses is dialled the Happy
    /// Eyeballs way ([`Client::race`]): the addresses are interleaved by
    /// family, one attempt starts, and each further one starts once this
    /// passes or the attempt before it fails, whichever comes first; the
    /// first to succeed wins and the rest are abandoned. Without it an
    /// address that never answers — an IPv6 address the server does not
    /// listen on, over QUIC above all, where nothing refuses the packet —
    /// holds the dial for the whole handshake timeout before the next one is
    /// tried. [`ClientConfig::CONNECTION_ATTEMPT_DELAY`] (250 ms, RFC 8305
    /// §8's recommendation) by default. Zero starts every attempt at once.
    pub connection_attempt_delay: f64,

    /// How many idle connections [`Client::send`] keeps for reuse, and for
    /// how long; see [`Pool`]. On by default; a
    /// [`PoolLimits::per_origin`] of zero turns reuse off, so every request
    /// dials a connection of its own and closes it.
    pub pool: PoolLimits,

    /// How many redirects [`Client::send`] follows before it returns the
    /// redirect it is given. Zero, the default, follows none: every response
    /// comes back as it came.
    ///
    /// Following one rewrites the request as RFC 9110 §15.4 describes; see
    /// [`Client::redirect`].
    pub max_redirects: u32,

    /// Asked before each redirect is followed, within
    /// [`ClientConfig::max_redirects`]; `false` returns the redirect as it
    /// came. `None`, the default, follows every redirect [`Client::redirect`]
    /// can. `Authorization`, `Proxy-Authorization` and `Cookie` are taken
    /// off a request redirected to another origin whatever this says.
    pub redirect_policy: Option<RedirectPolicy>,

    /// The certificate and key to present when a server asks for one
    /// (mutual TLS, RFC 8446 §4.4.2), over TCP and QUIC alike. `None`, the
    /// default, presents nothing.
    pub identity: Option<crate::tls::Identity>,

    /// Unix domain sockets to reach origins through, keyed by a URL whose
    /// origin they stand for (`http://api.internal`,
    /// `https://example.com:8443`); the path and anything past the origin
    /// in the key are ignored, and a key that is not such a URL matches
    /// nothing. Keys and requests are compared by [`URL::http_origin`], so
    /// a `ws` URL reaches the socket listed for `http` at the same host and
    /// port, and a `wss` URL the one listed for `https` (RFC 6455 §3: the
    /// WebSocket handshake is an HTTP request to that origin).
    ///
    /// A request to a listed origin goes over the socket and keeps its URL
    /// as it is — `Host`, cookies, HSTS and redirects all see the origin,
    /// not the socket — and an `https` origin still runs TLS over the
    /// socket, checking the certificate against the URL's host. Neither a
    /// proxy nor HTTP/3 is used for it.
    pub unix_sockets: HashMap<String, std::path::PathBuf>,

    /// The proxy every request goes through, unless
    /// [`ClientConfig::no_proxy`] exempts its host. `None`, the default,
    /// goes direct unless [`ClientConfig::proxy_from_environment`] says
    /// otherwise.
    ///
    /// Every scheme is tunnelled: `CONNECT` for an HTTP or HTTPS proxy
    /// (RFC 9110 §9.3.6), and a SOCKS5 `CONNECT` (RFC 1928) for SOCKS5, so
    /// the proxy relays octets and TLS runs end to end. HTTP/3 is never
    /// used through a proxy, and a client that offers only HTTP/3 fails a
    /// proxied request with [`Error::Invalid`] rather than go around it.
    /// [`Client::connect`] is held to it as well.
    pub proxy: Option<Proxy>,

    /// The hosts [`ClientConfig::proxy`] does not apply to, in the
    /// `no_proxy` syntax [`NoProxy::parse`] reads.
    pub no_proxy: NoProxy,

    /// Whether to take the proxy from the environment when
    /// [`ClientConfig::proxy`] is `None`: `http_proxy`, `https_proxy`,
    /// `all_proxy` and `no_proxy`, as [`ProxyEnvironment`] reads them
    /// (only the lowercase `http_proxy`, against httpoxy). Off by default,
    /// so a program goes through a proxy only when asked to. The variables
    /// are read once, when the client is made.
    pub proxy_from_environment: bool,

    /// What turns a host name into addresses. [`SystemResolver`], the
    /// platform's resolver, by default. An IP literal is never handed to
    /// it.
    pub resolver: Arc<dyn Resolver>,

    /// The most TLS sessions kept to resume with, across every origin; see
    /// [`SessionCache`]. [`ClientConfig::MAX_TLS_SESSIONS`] by default; zero
    /// turns resumption off, as does [`TLSConfig::session_tickets`] off.
    /// Early data is never sent, whatever this says.
    ///
    /// [`TLSConfig::session_tickets`]: crate::tls::TLSConfig::session_tickets
    pub max_tls_sessions: usize,

    /// Whether `Alt-Svc` (RFC 7838) is followed to HTTP/3: an `h3`
    /// alternative a server advertises over a secure connection is
    /// remembered for its `ma`, and the next connection to that origin
    /// tries it over QUIC first, starting TCP too once
    /// [`ClientConfig::connection_attempt_delay`] passes with no answer;
    /// whichever connects first carries the request. An alternative that
    /// fails, or loses that race, is forgotten. The certificate is checked against the origin's
    /// host, wherever the alternative points (RFC 7838 §2.1).
    ///
    /// On by default; it takes effect only when [`ClientConfig::versions`]
    /// offers HTTP/3 beside a TCP version, and never through a proxy or a
    /// Unix socket. See [`Client::alternatives`].
    pub alt_svc: bool,

    /// How many origins and alternatives [`ClientConfig::alt_svc`]
    /// remembers.
    pub alt_svc_limits: AltSvcLimits,

    /// When a failed request is sent again; see [`RetryPolicy`]. None by
    /// default.
    pub retry: RetryPolicy,

    /// The username and password to answer a `401` challenge with
    /// (RFC 9110 §11.6.1), keyed as [`ClientConfig::unix_sockets`] is, by an
    /// URL whose origin they are for.
    ///
    /// A `401` from a listed origin whose `WWW-Authenticate` offers Digest
    /// (RFC 7616: SHA-256 preferred over MD5, `qop=auth`) or Basic
    /// (RFC 7617) is answered once, and what answered it is sent
    /// unprompted with later requests to that origin. A request whose body
    /// cannot be sent again ([`Body::Stream`]) gets the `401` back, and the
    /// requests after it carry the answer. The credentials go to
    /// no other origin, a redirect's included. Basic, which sends the
    /// password as it is, is used only over TLS unless
    /// [`ClientConfig::basic_over_plaintext`] allows it. A request that
    /// already carries `Authorization` is left alone.
    pub credentials: HashMap<String, Credentials>,

    /// Whether Basic authentication may be sent over plaintext HTTP. Off by
    /// default: anyone on the path could read the password.
    pub basic_over_plaintext: bool,

    /// In seconds, how long an HTTP/1.1 request carrying
    /// `Expect: 100-continue` waits for `100 Continue` before it sends its
    /// content anyway; see [`H1Connection::with_expect_timeout`].
    /// [`ClientConfig::EXPECT_TIMEOUT`] by default; zero sends the content
    /// at once. HTTP/2 and HTTP/3 send the content at once whatever this
    /// says, as RFC 9110 §10.1.1 lets a client.
    pub expect_timeout: f64,

    /// What the connections this client opens act as: [`Role::UserAgent`],
    /// the default, or [`Role::Proxy`].
    ///
    /// A user agent adds `Accept-Encoding` to a request that has none and
    /// decodes a coded response before handing it over
    /// ([`Limits::content_codings`]). A proxy does neither: it forwards
    /// requests for clients of its own, and coding or decoding on their
    /// behalf would transform the content they asked for (RFC 9110 §7.7)
    /// and change its validators. A gateway or reverse proxy that reaches
    /// its upstreams through a `Client` sets this to [`Role::Proxy`].
    ///
    /// Only the connections change. Cookies, HSTS, `Alt-Svc`, redirects and
    /// credentials keep their own settings, which a proxy usually turns off.
    /// A role that does not send requests ([`Role::is_client`] false) is
    /// refused when a connection is opened, with [`Error::Invalid`].
    pub role: Role,
}

impl ClientConfig {
    /// A configuration for small memory: [`ClientConfig::default`] with
    /// [`ClientLimits::compact`] and [`PoolLimits::compact`].
    pub fn compact() -> Self {
        Self { limits: ClientLimits::compact(), pool: PoolLimits::compact(), ..Self::default() }
    }

    /// The default for [`ClientConfig::request_timeout`], in seconds.
    ///
    /// The per-step timeouts in [`Limits`] each allow a server to stretch one
    /// step out, so their sum can run to over half an hour; this bounds what a
    /// caller waits for one answer. An upload that takes longer than five
    /// minutes to send, which [`Limits::send_timeout`] (30 minutes) would
    /// allow, needs this raised.
    ///
    /// [`Limits::send_timeout`]: crate::types::Limits::send_timeout
    pub const REQUEST_TIMEOUT: f64 = 300.0;

    /// The default for [`ClientConfig::connection_attempt_delay`], in
    /// seconds: RFC 8305 §8 recommends 250 ms.
    pub const CONNECTION_ATTEMPT_DELAY: f64 = 0.25;

    /// The default for [`ClientConfig::max_informational_responses`].
    ///
    /// RFC 9110 §15.2 lets a server send any number of 1xx responses, but in
    /// practice a request sees at most a `100 Continue` and a `103 Early
    /// Hints` or two; eight leaves room for that and little else.
    pub const MAX_INFORMATIONAL_RESPONSES: u32 = 8;

    /// The default for [`ClientConfig::max_tls_sessions`]: enough for a
    /// couple of sessions to each of a few dozen origins.
    pub const MAX_TLS_SESSIONS: usize = 64;

    /// The default for [`ClientConfig::expect_timeout`], in seconds: one
    /// second, what curl waits.
    pub const EXPECT_TIMEOUT: f64 = 1.0;
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            versions: VERSIONS.to_vec(),
            limits: ClientLimits::default(),
            secure: true,
            roots: None,
            tls: crate::tls::TLSConfig::default(),
            ech: std::collections::HashMap::new(),
            cookies: true,
            hsts: true,
            max_informational_responses: Self::MAX_INFORMATIONAL_RESPONSES,
            request_timeout: Self::REQUEST_TIMEOUT,
            total_timeout: 0.0,
            connection_attempt_delay: Self::CONNECTION_ATTEMPT_DELAY,
            pool: PoolLimits::default(),
            max_redirects: 0,
            redirect_policy: None,
            identity: None,
            unix_sockets: HashMap::new(),
            proxy: None,
            no_proxy: NoProxy::default(),
            proxy_from_environment: false,
            resolver: Arc::new(SystemResolver),
            max_tls_sessions: Self::MAX_TLS_SESSIONS,
            alt_svc: true,
            alt_svc_limits: AltSvcLimits::default(),
            retry: RetryPolicy::default(),
            credentials: HashMap::new(),
            basic_over_plaintext: false,
            expect_timeout: Self::EXPECT_TIMEOUT,
            role: Role::UserAgent,
        }
    }
}

/// Turns a host name into the addresses to dial; see
/// [`ClientConfig::resolver`].
///
/// A resolver of one's own can pin names to addresses, consult DNS over
/// HTTPS, or keep a cache. The addresses come back in the order to try
/// them; the client interleaves the families as RFC 8305 asks
/// ([`Client::interleave`]).
pub trait Resolver: Send + Sync {
    /// The addresses `host` resolves to, each with `port`.
    ///
    /// # Errors
    ///
    /// Whatever stopped the lookup; an empty list is answered by the client
    /// with [`Error::IO`].
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, Error>> + Send + 'a>>;
}

/// The platform's resolver, through Tokio's `lookup_host`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, Error>> + Send + 'a>> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }
}

/// When [`Client::send`] sends a request again after it failed; see
/// [`ClientConfig::retry`].
///
/// A request is retried when its exchange fails with [`Error::IO`],
/// [`Error::Closed`] or [`Error::Timeout`], is refused unprocessed
/// ([`Client::unprocessed`]), or is answered with one of
/// [`RetryPolicy::statuses`], up to [`RetryPolicy::max_retries`] times — and
/// only when its body can be sent again (not a [`Body::Stream`]) and, with
/// [`RetryPolicy::idempotent_only`], its method is idempotent (RFC 9110
/// §9.2.2), so that sending it twice cannot do twice what it asks.
///
/// Between attempts it waits an exponential backoff with jitter: half of
/// `backoff × 2ⁿ` (at most [`RetryPolicy::max_backoff`]) plus a random part
/// of the other half, so clients that failed together do not come back
/// together. A response's `Retry-After` (RFC 9110 §10.2.3) replaces the
/// backoff when it asks for longer; one asking for longer than
/// [`RetryPolicy::max_retry_after`] is not waited for, and the response is
/// returned as it came. Every wait counts towards the request's total
/// timeout.
///
/// This is separate from what [`Client::send`] always sends again at once: a
/// request on a pooled connection that turns out to have been closed while it
/// sat idle, and one the server says it did not process, the first
/// [`Client::MAX_RESENDS`] times.
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    /// The most times one request is sent again. Zero, the default, never
    /// retries.
    pub max_retries: u32,
    /// Whether only idempotent methods are retried. On by default; off, a
    /// `POST` is retried too, which only a caller that knows the server
    /// deduplicates should allow.
    pub idempotent_only: bool,
    /// The statuses that are retried. [`RetryPolicy::STATUSES`] by default:
    /// `429 Too Many Requests` and `503 Service Unavailable`, the two that
    /// say to come back later.
    pub statuses: Vec<u16>,
    /// In seconds, the first backoff. [`RetryPolicy::BACKOFF`] by default.
    pub backoff: f64,
    /// In seconds, the longest backoff. [`RetryPolicy::MAX_BACKOFF`] by
    /// default.
    pub max_backoff: f64,
    /// In seconds, the longest `Retry-After` waited for.
    /// [`RetryPolicy::MAX_RETRY_AFTER`] by default.
    pub max_retry_after: f64,
}

impl RetryPolicy {
    /// The default for [`RetryPolicy::statuses`].
    pub const STATUSES: [u16; 2] = [429, 503];
    /// The default for [`RetryPolicy::backoff`], in seconds.
    pub const BACKOFF: f64 = 0.1;
    /// The default for [`RetryPolicy::max_backoff`], in seconds.
    pub const MAX_BACKOFF: f64 = 10.0;
    /// The default for [`RetryPolicy::max_retry_after`], in seconds.
    pub const MAX_RETRY_AFTER: f64 = 60.0;

    /// The backoff before retry number `retry` (counting from zero), with
    /// its jitter.
    pub fn backoff_for(&self, retry: u32) -> Duration {
        let base = if self.backoff.is_finite() && self.backoff > 0.0 { self.backoff } else { 0.0 };
        let ceiling = if self.max_backoff.is_finite() && self.max_backoff > 0.0 { self.max_backoff } else { 0.0 };
        let full = (base * 2f64.powi(i32::try_from(retry.min(32)).unwrap_or(32))).min(ceiling);

        let mut octets = [0u8; 4];
        let jitter = match crate::helpers::random::Random::fill(&mut octets) {
            Ok(()) => f64::from(u32::from_le_bytes(octets)) / f64::from(u32::MAX),
            Err(_) => 0.5,
        };

        Duration::try_from_secs_f64(full / 2.0 + full / 2.0 * jitter).unwrap_or(Duration::ZERO)
    }

    /// A `Retry-After` value in seconds from `now` (seconds since the Unix
    /// epoch): a delay in seconds, or an HTTP-date (RFC 9110 §10.2.3). A date
    /// in the past is zero; anything else that does not read is `None`.
    pub fn retry_after(value: &str, now: u64) -> Option<f64> {
        let value = value.trim_ascii();

        if !value.is_empty() && value.bytes().all(|octet| octet.is_ascii_digit()) {
            // A delay too long for `u64` is still a delay, and far past any
            // cap.
            return Some(value.parse::<u64>().map_or(f64::MAX, |seconds| seconds as f64));
        }

        crate::codecs::date::HTTPDate::parse(value, now).map(|at| at.saturating_sub(now) as f64)
    }

    /// Whether an error is one a request is retried after.
    ///
    /// The error does not say which version it came from, so a code that means
    /// "not processed" in either is taken: the methods retried here are ones
    /// that may be sent again in any case.
    pub fn retries_error(error: &Error) -> bool {
        matches!(error, Error::IO(_) | Error::Closed | Error::Timeout(_))
            || [Version::V2_0, Version::V3_0].into_iter().any(|version| Client::unprocessed(version, error))
    }

    /// How long to wait before retry number `retry` of a request sent with
    /// `method` that ended in `outcome`, or `None` when it is not retried.
    /// `replayable` says whether the request's body can be sent again.
    pub fn delay(&self, method: Method, replayable: bool, retry: u32, outcome: &Result<Message, Error>) -> Option<Duration> {
        if retry >= self.max_retries || !replayable || (self.idempotent_only && !method.is_idempotent()) {
            return None;
        }

        let backoff = self.backoff_for(retry);

        match outcome {
            Err(error) if Self::retries_error(error) => Some(backoff),
            Err(_) => None,
            Ok(response) => {
                let status = response.status_code?;
                if !self.statuses.contains(&status) {
                    return None;
                }

                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
                match response.headers.get("retry-after").and_then(|value| Self::retry_after(value, now)) {
                    Some(seconds) if seconds.is_nan() || seconds > self.max_retry_after => None,
                    Some(seconds) => Some(backoff.max(Duration::try_from_secs_f64(seconds).unwrap_or(Duration::ZERO))),
                    None => Some(backoff),
                }
            }
        }
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 0,
            idempotent_only: true,
            statuses: Self::STATUSES.to_vec(),
            backoff: Self::BACKOFF,
            max_backoff: Self::MAX_BACKOFF,
            max_retry_after: Self::MAX_RETRY_AFTER,
        }
    }
}

/// A redirect about to be followed, as [`ClientConfig::redirect_policy`]
/// is asked about it.
#[derive(Debug, Clone, Copy)]
pub struct Redirect<'a> {
    /// The URL that answered with the redirect.
    pub from: &'a URL,
    /// Where it points, resolved.
    pub to: &'a URL,
    /// The redirect's status: 301, 302, 303, 307 or 308.
    pub status: u16,
    /// The method of the request that was redirected.
    pub method: Method,
    /// Which redirect of the request this is, counting from 1.
    pub hop: u32,
}

/// Decides whether a redirect is followed; see
/// [`ClientConfig::redirect_policy`].
pub type RedirectPolicy = Arc<dyn Fn(&Redirect<'_>) -> bool + Send + Sync>;

/// What a [`Client`] answered an origin's last authentication challenge
/// with, and sends unprompted until the origin challenges again.
#[derive(Debug, Clone)]
pub enum Authentication {
    /// Basic (RFC 7617): the `Authorization` value, sent as it is.
    Basic(String),
    /// Digest (RFC 7616): the challenge's parameters, and the last nonce
    /// count used with them, which each request raises.
    Digest {
        /// The challenge's parameters.
        digest: Digest,
        /// The last `nc` sent.
        count: u32,
    },
}

/// The limits a client applies on top of the per-message [`Limits`].
#[derive(Debug, Clone)]
pub struct ClientLimits {
    /// The limits each connection holds itself to.
    pub message: Limits,
    /// In seconds, how long establishing one connection may take, TLS
    /// handshake included. Zero waits forever.
    pub connection_timeout: f64,
}

impl Default for ClientLimits {
    /// [`Limits::default`] with no floor on how fast a body arrives
    /// ([`Limits::min_body_rate`] zero): a client chose its server, and
    /// responses that trickle on purpose — server-sent events, streamed
    /// generation — are common. A server faces peers it did not choose, and
    /// keeps the floor.
    fn default() -> Self {
        Self { message: Limits { min_body_rate: 0, ..Limits::default() }, connection_timeout: 10.0 }
    }
}

impl ClientLimits {
    /// Client limits for small memory: [`Limits::compact`] for each
    /// connection, with no floor on how fast a body arrives, as in
    /// [`ClientLimits::default`].
    pub fn compact() -> Self {
        Self { message: Limits { min_body_rate: 0, ..Limits::compact() }, ..Self::default() }
    }
}

/// An HTTP client.
///
/// Holds the configuration a connection is made with, the cookie and HSTS
/// state that outlives one request, and the idle connections
/// [`Client::send`] reuses. Use [`Client::connect`] or [`Client::open`] to
/// hold a connection of your own.
pub struct Client {
    /// How this client is configured.
    pub config: ClientConfig,
    /// The cookie jar, unless [`ClientConfig::cookies`] turned it off.
    pub jar: Option<Arc<CookieJar>>,
    /// The HSTS store, unless [`ClientConfig::hsts`] turned it off.
    pub store: Option<Arc<HSTSStore>>,
    /// The TLS configuration dials go out with, built by [`Client::connector`]
    /// on the first secure dial and reused for every one after it.
    #[cfg(feature = "tls")]
    pub connector: std::sync::OnceLock<SslConnector>,
    /// The certificates QUIC dials verify against, built by
    /// [`Client::trust_store`] on the first QUIC dial and shared by every one
    /// after it.
    #[cfg(feature = "http3")]
    pub trusted: std::sync::OnceLock<Arc<X509Store>>,
    /// The idle connections [`Client::send`] reuses, held to
    /// [`ClientConfig::pool`].
    pub pool: Arc<Pool>,
    /// The TLS-over-TCP sessions dials resume with, by authority.
    #[cfg(feature = "tls")]
    pub sessions: Arc<SessionCache<boring::ssl::SslSession>>,
    /// The QUIC sessions dials resume with, by authority.
    pub quic_sessions: Arc<SessionCache<SessionTicket>>,
    /// The HTTP/3 alternatives servers advertised, when
    /// [`ClientConfig::alt_svc`] is on and both TCP and QUIC are offered.
    pub alternatives: Option<Arc<AltSvcCache>>,
    /// What [`ClientConfig::credentials`] answered each origin's challenge
    /// with, by origin.
    pub authentication: Mutex<HashMap<String, Authentication>>,
    /// The client nonce of the first request after each origin's challenge,
    /// where the challenge named a `-sess` Digest algorithm: RFC 7616 §3.4.2
    /// makes the session key of every later request from it.
    session_cnonces: Mutex<HashMap<String, String>>,
    /// [`ClientConfig::credentials`], keyed by each URL's origin.
    pub credentials: HashMap<String, Credentials>,
    /// [`ClientConfig::unix_sockets`], keyed by each URL's origin.
    pub sockets: HashMap<String, std::path::PathBuf>,
    /// The proxies in use: [`ClientConfig::proxy`], or what the environment
    /// named, or the reason the environment could not be read, which every
    /// request then fails with.
    pub proxies: Result<Option<ProxyEnvironment>, String>,
    /// The TLS configuration an HTTPS proxy is reached with, built on the
    /// first dial through one.
    #[cfg(feature = "tls")]
    pub proxy_connector: std::sync::OnceLock<SslConnector>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(ClientConfig::default())
    }
}

/// # Sending requests
///
/// What most programs need: build a client, then send requests with the
/// method calls ([`Client::get`], [`Client::post`], ...), which take
/// fields, query parameters and timeouts through the [`RequestBuilder`]
/// they hand back, or [`Client::send`] a [`Request`] built by hand. Each
/// takes a pooled connection or dials one, and the client's cookie and
/// HSTS state is kept up to date.
impl Client {
    /// A client with this configuration.
    pub fn new(config: ClientConfig) -> Self {
        let jar = config.cookies.then(|| Arc::new(CookieJar::new().with_limits(config.limits.message)));
        let store = config.hsts.then(|| Arc::new(HSTSStore::new().with_limits(config.limits.message)));

        let pool = Pool::new(config.pool);

        let racing = cfg!(feature = "http3")
            && config.versions.contains(&Version::V3_0)
            && config.versions.iter().any(|version| version.transport() == TransportKind::Stream);
        let alternatives = (config.alt_svc && racing).then(|| Arc::new(AltSvcCache::new().with_limits(config.alt_svc_limits)));

        let by_origin = |key: &String| URL::parse(key).ok().map(|url| url.http_origin());
        let credentials = config.credentials.iter().filter_map(|(key, credentials)| Some((by_origin(key)?, credentials.clone()))).collect();
        let sockets = config.unix_sockets.iter().filter_map(|(key, path)| Some((by_origin(key)?, path.clone()))).collect();

        let proxies = match &config.proxy {
            Some(proxy) => Ok(Some(ProxyEnvironment { http: Some(proxy.clone()), https: Some(proxy.clone()), all: None, no_proxy: config.no_proxy.clone() })),
            None if config.proxy_from_environment => ProxyEnvironment::read().map(Some).map_err(|error| error.to_string()),
            None => Ok(None),
        };

        Self {
            #[cfg(feature = "tls")]
            sessions: Arc::new(SessionCache::new(config.max_tls_sessions)),
            quic_sessions: Arc::new(SessionCache::new(config.max_tls_sessions)),
            alternatives,
            authentication: Mutex::new(HashMap::new()),
            session_cnonces: Mutex::new(HashMap::new()),
            credentials,
            sockets,
            proxies,
            #[cfg(feature = "tls")]
            proxy_connector: std::sync::OnceLock::new(),
            config,
            jar,
            store,
            #[cfg(feature = "tls")]
            connector: std::sync::OnceLock::new(),
            #[cfg(feature = "http3")]
            trusted: std::sync::OnceLock::new(),
            pool,
        }
    }

    /// Sends one request and returns the response.
    ///
    /// `request.target` is the absolute URL to fetch (`https://example.com/a?b`);
    /// it is sent on as the path and query the connection needs, and the
    /// request is framed in whichever version the connection negotiates.
    /// HSTS is applied to the URL first; `Cookie` is filled in from the jar
    /// unless the request carries one, and `Host` by the connection's own
    /// [`Client::request_finalizer`]; and any `Set-Cookie` and
    /// `Strict-Transport-Security` on the response are taken into the
    /// client's state.
    ///
    /// The connection comes from [`Client::pool`] when one to the same origin
    /// is idle there, and goes back to it once the exchange is over — for
    /// HTTP/1.x, once the response body has been read or let go of — so a
    /// run of requests to one origin pays for one handshake. A pooled
    /// connection the server has closed meanwhile fails the request before
    /// any response arrives; the request is then sent again on a fresh
    /// connection, but only when that is safe: its method is idempotent
    /// (RFC 9110 §9.2.2), which RFC 9112 §9.3.1 makes the condition for
    /// retrying automatically, and its body can be sent again (not a
    /// [`Body::Stream`]). A request an HTTP/2 or HTTP/3 server says it did not
    /// process, as one closing a connection or short of streams does, is sent
    /// again the same way whatever its method (RFC 9113 §8.7, RFC 9114 §5.2).
    ///
    /// Redirects are followed up to [`ClientConfig::max_redirects`] times —
    /// none by default — as [`Client::redirect`] describes; past that, or for
    /// a redirect that cannot be followed, the redirect is returned as it
    /// came. `response.is_redirection()` and `response.headers.get("location")`
    /// say where it points.
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), soyokaze::Error> {
    /// use soyokaze::{Client, Method, Request};
    ///
    /// let client = Client::default();
    /// let request = Request::new(Method::POST, "https://example.com/items").with_header("content-type", "application/json").with_body(r#"{"name":"soyokaze"}"#);
    /// let mut response = client.send(request).await?;
    ///
    /// let text = response.text().await?;
    /// println!("{} {text}", response.status_code);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the target is not an absolute URL
    /// this client can dial, and otherwise as [`Client::open`] and
    /// [`Client::request`].
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        self.send_with(request, RequestOptions::default()).await
    }

    /// [`Client::send`], with the timeouts `options` names in place of the
    /// client's own.
    ///
    /// `options.timeout` bounds each exchange up to its response's head, as
    /// [`ClientConfig::request_timeout`] does, and `options.total_timeout`
    /// bounds everything up to the last octet of the body, as
    /// [`ClientConfig::total_timeout`] does; a field left `None` takes the
    /// client's value.
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), soyokaze::Error> {
    /// use soyokaze::{Client, Method, Request, RequestOptions};
    ///
    /// let client = Client::default();
    /// let request = Request::new(Method::GET, "https://example.com/search").with_params(&[("q", "soyokaze")]);
    /// let options = RequestOptions { timeout: Some(5.0), total_timeout: Some(30.0) };
    /// let mut response = client.send_with(request, options).await?;
    /// let text = response.text().await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Client::send`]; [`Error::Timeout`] once either timeout passes
    /// before the response's head, and from reading the body once
    /// `total_timeout` passes.
    pub async fn send_with(&self, request: Request, options: RequestOptions) -> Result<Response, Error> {
        let timeout = options.timeout.unwrap_or(self.config.request_timeout);
        let total = options.total_timeout.unwrap_or(self.config.total_timeout);
        let deadline = sync::Timeout::duration(total).and_then(|total| Instant::now().checked_add(total));

        let sending = std::pin::pin!(self.follow(request, timeout));
        let mut response = sync::Timeout::within(total, sending).await??;

        if let Some(deadline) = deadline
            && let Some(Body::Stream(stream)) = &mut response.body
        {
            stream.deadline(Some(deadline));
        }

        Ok(response)
    }

    /// A request of any `method` to `url`, sent once awaited; see
    /// [`RequestBuilder`] and [`Client::send`]. An extension method
    /// ([`Method::Other`]) is sent as written, carries a body if one is
    /// given with [`RequestBuilder::body`], and is never retried on its own
    /// (it is not idempotent: [`Method::is_idempotent`]).
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), soyokaze::Error> {
    /// use soyokaze::{Client, Method};
    ///
    /// let client = Client::default();
    /// let method: Method = "PROPFIND".parse().map_err(|_| soyokaze::Error::Invalid("not a method".into()))?;
    /// let response = client.fetch(method, "https://example.com/dav/").header("depth", "1").await?;
    /// # let _ = response;
    /// # Ok(())
    /// # }
    /// ```
    pub fn fetch(&self, method: Method, url: &str) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(method, url))
    }

    /// A `GET` of `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn get(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::GET, url))
    }

    /// A `HEAD` of `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn head(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::HEAD, url))
    }

    /// A `POST` of `body` to `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn post(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::POST, url).with_body(body))
    }

    /// A `PUT` of `body` to `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn put(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::PUT, url).with_body(body))
    }

    /// A `PATCH` of `body` to `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn patch(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::PATCH, url).with_body(body))
    }

    /// A `DELETE` of `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn delete(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::DELETE, url))
    }

    /// An `OPTIONS` of `url`, sent once awaited; see [`RequestBuilder`] and [`Client::send`].
    pub fn options(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder::new(self, Request::new(Method::OPTIONS, url))
    }

    /// Opens a WebSocket connection.
    ///
    /// The handshake follows whichever version was negotiated: an HTTP/1.1
    /// upgrade, or extended CONNECT over HTTP/2 and HTTP/3. A server that
    /// speaks one of those without allowing extended CONNECT is dialled again
    /// over HTTP/1.1, when the client offers it; see
    /// [`Client::open_switchable`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the URL will not parse or the server's
    /// handshake does not check out, [`Error::Timeout`] when the handshake
    /// takes longer than [`ClientConfig::request_timeout`], or the dial and
    /// the handshake together longer than [`ClientConfig::total_timeout`],
    /// and otherwise as [`Client::open`] and
    /// [`AnyConnection::open_websocket`].
    pub async fn websocket(&self, url: &str) -> Result<WebSocketConnection<Box<dyn Transport>>, Error> {
        self.websocket_with(url, &WebSocketOptions::default()).await
    }

    /// [`Client::websocket`], with fields of the caller's own and
    /// subprotocols to offer ([`WebSocketOptions`]).
    ///
    /// The handshake carries the jar's cookies for the URL unless `options`
    /// sets `Cookie` itself, and the authentication
    /// [`ClientConfig::credentials`] answered the origin with, unless it sets
    /// `Authorization`; any `Set-Cookie` on the server's answer is taken into
    /// the jar. The subprotocol the server picked is
    /// [`WebSocketConnection::subprotocol`].
    ///
    /// # Errors
    ///
    /// As [`Client::websocket`], and [`WebSocketOptions::check`].
    pub async fn websocket_with(&self, url: &str, options: &WebSocketOptions) -> Result<WebSocketConnection<Box<dyn Transport>>, Error> {
        options.check()?;

        let opening = std::pin::pin!(self.upgrade_websocket(url, options));
        sync::Timeout::within(self.config.total_timeout, opening).await?
    }

    /// The dial and the handshake of [`Client::websocket_with`].
    async fn upgrade_websocket(&self, url: &str, options: &WebSocketOptions) -> Result<WebSocketConnection<Box<dyn Transport>>, Error> {
        let now = Instant::now();
        let mut url = URL::parse(url)?;
        self.apply_hsts(&mut url, now);

        let mut options = options.clone();
        if let Some(jar) = &self.jar
            && !options.headers.contains("cookie")
            && let Some(cookie) = jar.cookie(&url, now)
        {
            options.headers.append("cookie", cookie);
        }

        let connection = self.open_switchable(&url).await?;
        // The handshake is a GET over HTTP/1.1 (RFC 6455 §4.1) and an
        // extended CONNECT above it (RFC 8441 §5, RFC 9220 §3), and Digest
        // hashes the method that is sent.
        let method = match connection.version() {
            Version::V1_0 | Version::V1_1 => Method::GET,
            Version::V2_0 | Version::V3_0 => Method::CONNECT,
        };
        self.authorize(&url, method, &mut options.headers)?;

        let authority = url.authority();
        let handshake = Box::pin(connection.open_websocket_with(&authority, &url.target, self.config.limits.message, &options));
        let (socket, response) = sync::Timeout::within(self.config.request_timeout, handshake).await??;

        if let Some(jar) = &self.jar {
            let set: Vec<&str> = response.headers.get_all("set-cookie").collect();
            if !set.is_empty() {
                jar.learn(&url, &set, now);
            }
        }

        Ok(socket)
    }

    /// Asks the UDP proxy `template` names to relay UDP to `host` and
    /// `port` (RFC 9298), and returns the session once it accepts.
    ///
    /// `template` is the proxy's URI template, a whole `https` URI naming
    /// `{target_host}` and `{target_port}` — for the default one,
    /// `https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/`.
    /// The connection the session runs over is its own: over HTTP/3 the
    /// payloads travel in QUIC DATAGRAM frames, and over HTTP/2 and
    /// HTTP/1.1 in DATAGRAM capsules on the stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a template or target that will not
    /// do, [`Error::Protocol`] when the proxy refuses, [`Error::Timeout`]
    /// as [`Client::websocket`] does, and otherwise as [`Client::open`] and
    /// [`AnyConnection::open_tunnel`].
    pub async fn udp_proxy(&self, template: &str, host: &str, port: u16) -> Result<crate::connectudp::UDPProxySession, Error> {
        let opening = std::pin::pin!(self.open_udp_proxy(template, host, port));
        sync::Timeout::within(self.config.total_timeout, opening).await?
    }

    /// The dial and the handshake of [`Client::udp_proxy`].
    async fn open_udp_proxy(&self, template: &str, host: &str, port: u16) -> Result<crate::connectudp::UDPProxySession, Error> {
        use crate::connectudp::{ConnectUDP, UDPProxySession, UDPTarget, UDPTemplate};

        let template = UDPTemplate::new(template)?;
        let target = UDPTarget::new(host, port)?;

        let mut url = URL::parse(&template.expand(&target))?;
        self.apply_hsts(&mut url, Instant::now());

        let connection = self.open_switchable(&url).await?;
        let mut request = ConnectUDP::request(&template, &url.authority(), &target, connection.version())?;
        self.authorize(&url, request.method.unwrap_or(Method::CONNECT), &mut request.headers)?;

        let shared = connection.share();
        let handshake = Box::pin(connection.open_tunnel(request, self.config.limits.message.read_timeout));
        let (transport, buffered, response) = sync::Timeout::within(self.config.request_timeout, handshake).await??;
        // RFC 9298 §3.3, §3.5: a response that may not start the Capsule
        // Protocol is a failed attempt; dropping the tunnel aborts it.
        ConnectUDP::verify_response(&response)?;
        let datagrams = crate::datagram::HTTPDatagrams::open(transport, buffered, shared, response.stream_id, &self.config.limits.message).await?;
        Ok(UDPProxySession::new(datagrams, target))
    }
}

/// # Holding a connection
///
/// For a caller that wants the connection itself: to pipeline over it,
/// multiplex several streams on it, or keep it open.
impl Client {
    /// Opens a connection to a host on a given port.
    ///
    /// The port decides the transport, and so the versions available: QUIC
    /// carries HTTP/3, TCP carries HTTP/1.1 or HTTP/2 over TLS when
    /// [`ClientConfig::secure`] is set, and a Unix socket is always plaintext.
    /// The whole dial, TLS handshake included, is held to
    /// [`ClientLimits::connection_timeout`].
    ///
    /// A TCP port is reached through the proxy that applies to it
    /// ([`Client::proxy_for`]), as [`Client::open`] reaches a URL.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a QUIC port a proxy applies to, since
    /// it could only be dialled around the proxy, [`Error::IO`] when the
    /// transport cannot be established,
    /// [`Error::TLS`] when the handshake fails, [`Error::Version`] when no
    /// usable version is agreed, and [`Error::Timeout`] when the dial takes too
    /// long.
    pub async fn connect(&self, host: &str, target: Port) -> Result<AnyConnection, Error> {
        let id = self.id(host, &target);
        let authority = self.authority(host, &target);

        sync::Timeout::within(self.config.limits.connection_timeout, async move {
            let proxied = |port| {
                // QUIC is always secure, whatever `ClientConfig::secure` says.
                let secure = self.config.secure || matches!(target, Port::QUIC(_));
                let scheme = if secure { "https" } else { "http" };
                self.proxy_for(&URL { scheme: scheme.to_owned(), host: host.to_owned(), port, target: "/".to_owned() })
            };

            match target {
                Port::QUIC(port) => {
                    if proxied(port)?.is_some() {
                        return Err(Error::Invalid("HTTP/3 cannot go through a proxy".into()));
                    }
                    self.connect_quic(host, port, id, &authority).await
                }

                Port::TCP(port) => {
                    let transport: Box<dyn Transport> = match proxied(port)? {
                        Some(proxy) => self.dial_proxy(proxy, host, port).await?,
                        None => Box::new(self.dial_tcp(host, port).await?),
                    };
                    self.connect_stream(host, transport, id, &authority).await
                }

                Port::UDS(ref path) => {
                    let transport = UnixStream::connect(path).await?;
                    self.assemble(self.prior_version()?, Box::new(transport), id, &authority).await
                }
            }
        })
        .await?
    }

    /// Opens a connection for a URL, taking the transport from its scheme.
    ///
    /// A secure scheme dials QUIC when the client offers only HTTP/3, and TLS
    /// over TCP otherwise. An insecure scheme dials plain TCP. The whole dial
    /// is held to [`ClientLimits::connection_timeout`].
    ///
    /// # Errors
    ///
    /// As [`Client::connect`].
    ///
    /// An origin listed in [`ClientConfig::unix_sockets`] is reached over its
    /// socket; one a proxy applies to ([`Client::proxy_for`]) through a
    /// tunnel; and a secure origin with a remembered HTTP/3 alternative
    /// ([`Client::alternative`]) by racing QUIC against TCP.
    pub async fn open(&self, url: &URL) -> Result<AnyConnection, Error> {
        let id = self.id(&url.host, &Port::TCP(url.port));
        let authority = url.authority();

        sync::Timeout::within(self.config.limits.connection_timeout, async move {
            if let Some(path) = self.sockets.get(&url.http_origin()) {
                return self.connect_unix(url, path, id, &authority).await;
            }

            if let Some(proxy) = self.proxy_for(url)? {
                if self.only_quic() {
                    return Err(Error::Invalid("HTTP/3 cannot go through a proxy, and it is the only version offered".into()));
                }

                let transport = self.dial_proxy(proxy, &url.host, url.port).await?;
                return match url.is_secure() {
                    true => self.connect_stream_tls(&url.host, transport, id, &authority).await,
                    false => self.assemble(self.prior_version()?, transport, id, &authority).await,
                };
            }

            if !url.is_secure() {
                let transport = self.dial_tcp(&url.host, url.port).await?;
                return self.assemble(self.prior_version()?, Box::new(transport), id, &authority).await;
            }

            if self.only_quic() {
                return self.connect_quic(&url.host, url.port, id, &authority).await;
            }

            if let Some(service) = self.alternative(url) {
                return self.race_alternative(url, service, id, &authority).await;
            }

            let transport = self.dial_tcp(&url.host, url.port).await?;
            self.connect_stream_tls(&url.host, Box::new(transport), id, &authority).await
        })
        .await?
    }

    /// [`Client::open`], for a connection another protocol is to take over (a
    /// WebSocket, or a UDP proxying tunnel).
    ///
    /// HTTP/2 and HTTP/3 carry one only once the server's SETTINGS allow
    /// extended `CONNECT` (RFC 8441 §3, RFC 9220 §3), which many servers that
    /// speak them do not, while they still take the `Upgrade` of HTTP/1.1. TLS
    /// settles the version before the SETTINGS arrive, so this waits for them
    /// ([`AnyConnection::extended_connect`], held to
    /// [`ClientConfig::request_timeout`]), and when the answer is no, dials the
    /// origin once more offering HTTP/1.1 alone and no alternative service.
    ///
    /// # Errors
    ///
    /// As [`Client::open`] and [`AnyConnection::extended_connect`]:
    /// [`Error::Protocol`] when extended `CONNECT` is not allowed and
    /// [`ClientConfig::versions`] leaves HTTP/1.1 out.
    pub async fn open_switchable(&self, url: &URL) -> Result<AnyConnection, Error> {
        let connection = self.open(url).await?;
        match connection.version() {
            Version::V1_0 | Version::V1_1 => return Ok(connection),
            Version::V2_0 | Version::V3_0 => {}
        }

        let allowed = connection.extended_connect(self.config.limits.message.read_timeout);
        match sync::Timeout::within(self.config.request_timeout, allowed).await? {
            Ok(()) => Ok(connection),
            // Without TLS the version was pinned, not negotiated, so there is
            // nothing else to offer.
            Err(Error::Protocol(_)) if url.is_secure() && self.config.versions.contains(&Version::V1_1) => {
                Pool::discard(vec![connection]);
                self.open_upgradable(url).await
            }
            Err(error) => Err(error),
        }
    }

    /// Opens an HTTP/1.1 connection over TLS for a secure `url`, by the way
    /// [`Client::open`] would take to its origin: its Unix socket, its proxy,
    /// or TCP.
    async fn open_upgradable(&self, url: &URL) -> Result<AnyConnection, Error> {
        let id = self.id(&url.host, &Port::TCP(url.port));
        let authority = url.authority();

        sync::Timeout::within(self.config.limits.connection_timeout, async move {
            let transport: Box<dyn Transport> = if let Some(path) = self.sockets.get(&url.http_origin()) {
                Box::new(UnixStream::connect(path).await?)
            } else if let Some(proxy) = self.proxy_for(url)? {
                self.dial_proxy(proxy, &url.host, url.port).await?
            } else {
                Box::new(self.dial_tcp(&url.host, url.port).await?)
            };
            self.connect_stream_tls_offering(&url.host, transport, id, &authority, &[Version::V1_1]).await
        })
        .await?
    }

    /// Opens a connection for `url` over the Unix socket at `path`, with TLS
    /// over it for a secure URL; see [`ClientConfig::unix_sockets`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the socket cannot be reached, and otherwise as
    /// [`Client::connect_stream_tls`] and [`Client::assemble`].
    pub async fn connect_unix(&self, url: &URL, path: &std::path::Path, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let transport: Box<dyn Transport> = Box::new(UnixStream::connect(path).await?);
        match url.is_secure() {
            true => self.connect_stream_tls(&url.host, transport, id, authority).await,
            false => self.assemble(self.prior_version()?, transport, id, authority).await,
        }
    }

    /// The proxy a request to `url` goes through, or `None` to go direct;
    /// see [`ClientConfig::proxy`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when
    /// [`ClientConfig::proxy_from_environment`] is on and a proxy variable
    /// did not hold a proxy URL.
    pub fn proxy_for(&self, url: &URL) -> Result<Option<&Proxy>, Error> {
        match &self.proxies {
            Ok(Some(proxies)) => Ok(proxies.select(&url.scheme, &url.host, url.port)),
            Ok(None) => Ok(None),
            Err(reason) => Err(Error::Invalid(reason.clone())),
        }
    }

    /// Opens a tunnel to `host:port` through `proxy`: a TCP connection to
    /// the proxy, TLS to it for an HTTPS proxy, then the proxy's handshake
    /// ([`ProxyTunnel::open`]). For SOCKS5 the name is resolved here and the
    /// proxy is handed an address, the next one ([`Client::interleave`])
    /// over a connection of its own when it cannot reach the one before;
    /// every other scheme hands the proxy the name, so the local resolver
    /// never sees it.
    ///
    /// The transport handed back carries the target's octets; TLS to the
    /// target, if any, still has to run over it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the proxy cannot be reached or the name
    /// does not resolve, [`Error::TLS`] when TLS to an HTTPS proxy fails,
    /// and otherwise as [`ProxyTunnel::open`].
    pub async fn dial_proxy(&self, proxy: &Proxy, host: &str, port: u16) -> Result<Box<dyn Transport>, Error> {
        if proxy.scheme.resolves_remotely() {
            let tcp = self.dial_tcp(&proxy.host, proxy.port).await?;
            let mut transport: Box<dyn Transport> = match proxy.scheme {
                ProxyScheme::HTTPS => self.proxy_tls(&proxy.host, Box::new(tcp)).await?,
                ProxyScheme::HTTP | ProxyScheme::SOCKS5 | ProxyScheme::SOCKS5H => Box::new(tcp),
            };

            ProxyTunnel::default().open(&mut transport, proxy, host, port).await?;
            return Ok(transport);
        }

        let mut failure = Error::IO(std::io::Error::other(format!("{host} resolved to no address")));
        for address in Self::interleave(&self.resolve(host, port).await?) {
            let mut transport: Box<dyn Transport> = Box::new(self.dial_tcp(&proxy.host, proxy.port).await?);
            // Only the proxy's answer about this address moves on to the
            // next: what stops the handshake before that would stop it again.
            match ProxyTunnel::default().socks5_connect(&mut transport, &address.ip().to_string(), port, proxy.credentials.as_ref()).await? {
                0x00 => return Ok(transport),
                code => failure = ProxyTunnel::refused(code),
            }
        }
        Err(failure)
    }

    /// Runs TLS to an HTTPS proxy over `transport`, offering HTTP/1.1 alone
    /// (a `CONNECT` tunnel is an HTTP/1.1 exchange here) and checking the
    /// proxy's certificate against `host` and [`ClientConfig::roots`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when the handshake fails.
    pub async fn proxy_tls(&self, host: &str, transport: Box<dyn Transport>) -> Result<Box<dyn Transport>, Error> {
        #[cfg(not(feature = "tls"))]
        return {
            let _ = (host, transport);
            Err(Error::without("tls", "an HTTPS proxy"))
        };

        #[cfg(feature = "tls")]
        {
            let connector = match self.proxy_connector.get() {
                Some(connector) => connector,
                None => {
                    self.load_roots().await?;
                    let connector = self.config.tls.client(self.roots()?, &[Version::V1_1], None)?;
                    self.proxy_connector.get_or_init(|| connector)
                }
            };
            let config = connector.configure().map_err(Error::tls)?;
            Ok(Box::new(TLSStream::connect(config, host, transport).await?))
        }
    }

    /// Forgets what was learnt on the network the client was on: the
    /// alternatives that are not marked `persist=1` (RFC 7838 §2.2), and
    /// every TLS session kept to resume with; and stops reusing the pooled
    /// connections, whose paths may be gone without either end being told.
    /// Requests already on one go on. Call it when the host moves to another
    /// network.
    pub fn network_changed(&self) {
        self.pool.clear();
        if let Some(cache) = &self.alternatives {
            cache.network_changed();
        }
        #[cfg(feature = "tls")]
        self.sessions.clear();
        self.quic_sessions.clear();
    }

    /// The HTTP/3 alternative to try for `url`, when
    /// [`ClientConfig::alt_svc`] is on and the origin advertised one that
    /// has not expired; never for a host ECH is configured for, which HTTP/3
    /// cannot offer.
    pub fn alternative(&self, url: &URL) -> Option<AltService> {
        let cache = self.alternatives.as_ref()?;
        if !url.is_secure() || self.ech(&url.host).is_some() {
            return None;
        }
        cache.lookup(&url.origin(), "h3", Instant::now())
    }

    /// Races an HTTP/3 alternative against TCP, as
    /// [`ClientConfig::alt_svc`] describes: QUIC to `service` starts at
    /// once, TCP to the origin once [`ClientConfig::connection_attempt_delay`]
    /// passes (or at once when QUIC fails first), and the first connection
    /// made wins; the other attempt is abandoned. The alternative is
    /// forgotten when QUIC fails, and when TCP wins: an alternative that
    /// cannot connect within its head start — one that silently drops UDP,
    /// above all — would otherwise cost every later connection that head
    /// start for as long as it is remembered.
    ///
    /// A connection the alternative won sends `Alt-Used` naming it with every
    /// request (RFC 7838 §5, [`AltService::alt_used`]), so the server can
    /// tell the alternative was used and which.
    ///
    /// # Errors
    ///
    /// The TCP attempt's error, when both fail.
    pub async fn race_alternative(&self, url: &URL, service: AltService, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        enum Outcome {
            Alternative(Result<AnyConnection, Error>),
            Origin(Result<AnyConnection, Error>),
            Started,
        }

        let origin = url.origin();
        let forget = || {
            if let Some(cache) = &self.alternatives {
                cache.forget(&origin, &service);
            }
        };

        let quic = async {
            let host = service.host.as_deref().unwrap_or(&url.host);
            let addresses = self.resolve(host, service.port).await?;
            // Named for the alternative, not the origin, which is what
            // tells a response over it apart: see `Client::misdirected`.
            let id = self.id(host, &Port::QUIC(service.port));
            // The certificate is checked against the origin's host, not the
            // alternative's: RFC 7838 §2.1.
            let connection = self.connect_quic_to(&url.host, &addresses, id, authority).await?;
            Ok(connection.with_request_finalizer(self.request_finalizer(authority).with_alt_used(service.alt_used(&url.host))))
        };
        let tcp = async {
            let transport = self.dial_tcp(&url.host, url.port).await?;
            self.connect_stream_tls(&url.host, Box::new(transport), id, authority).await
        };
        let mut quic = std::pin::pin!(quic);
        let mut tcp = std::pin::pin!(tcp);

        let head_start = async {
            if let Some(delay) = sync::Timeout::duration(self.config.connection_attempt_delay) {
                tokio::time::sleep(delay).await;
            }
        };

        let first = tokio::select! {
            biased;
            result = &mut quic => Outcome::Alternative(result),
            () = head_start => Outcome::Started,
        };

        let outcome = match first {
            Outcome::Started => tokio::select! {
                biased;
                result = &mut quic => Outcome::Alternative(result),
                result = &mut tcp => Outcome::Origin(result),
            },
            outcome => outcome,
        };

        match outcome {
            Outcome::Alternative(Ok(connection)) => Ok(connection),
            // An alternative that could not beat TCP given a head start is
            // no use, and kept it would delay every new connection by the
            // head start for as long as it is remembered.
            Outcome::Origin(Ok(connection)) => {
                forget();
                Ok(connection)
            }
            Outcome::Alternative(Err(_)) => {
                forget();
                tcp.await
            }
            Outcome::Origin(Err(error)) => match quic.await {
                Ok(connection) => Ok(connection),
                Err(_) => {
                    forget();
                    Err(error)
                }
            },
            Outcome::Started => Err(Error::Closed),
        }
    }

    /// The addresses `host` resolves to on `port`: the address itself for
    /// an IP literal, and otherwise what [`ClientConfig::resolver`] says.
    ///
    /// # Errors
    ///
    /// As the resolver.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, Error> {
        if let Ok(address) = host.parse::<std::net::IpAddr>() {
            return Ok(vec![std::net::SocketAddr::new(address, port)]);
        }
        self.config.resolver.resolve(host, port).await
    }

    /// Sends a request and waits for the response.
    ///
    /// Informational (1xx) responses are read past, so what comes back is the
    /// real one — but no more than
    /// [`ClientConfig::max_informational_responses`] of them, and the whole
    /// exchange is held to [`ClientConfig::request_timeout`].
    ///
    /// Over HTTP/2 and HTTP/3 the request goes out on a stream of its own and
    /// only that stream's response answers it, so several requests can be in
    /// flight on one connection — from as many tasks, each with a handle from
    /// [`AnyConnection::share`]. HTTP/1.x carries one exchange at a time.
    /// See [`AnyConnection::request`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the server sends more interim responses
    /// than allowed, [`Error::Timeout`] when the exchange runs past
    /// [`ClientConfig::request_timeout`], and otherwise any [`Error`] the
    /// connection raises. After any error on HTTP/1.x the exchange is left unfinished,
    /// and what the connection reads next may belong to it; close the
    /// connection rather than send another request over it.
    pub async fn request(&self, connection: &mut AnyConnection, request: Message) -> Result<Message, Error> {
        self.request_within(connection, request, self.config.request_timeout).await
    }

    /// [`Client::request`], held to `timeout` seconds (zero waits forever)
    /// instead of [`ClientConfig::request_timeout`].
    ///
    /// # Errors
    ///
    /// As [`Client::request`], with [`Error::Timeout`] once `timeout` passes.
    pub async fn request_within(&self, connection: &mut AnyConnection, request: Message, timeout: f64) -> Result<Message, Error> {
        let allowed = self.config.max_informational_responses;

        // Boxed: the exchange of whichever version is the largest part of
        // every future that sends a request (some 20 KB), and a caller that
        // awaits several sends in one function would otherwise hold a copy
        // of it per call site in an unoptimised build's stack frames.
        Box::pin(sync::Timeout::within(timeout, connection.request(request, allowed))).await?
    }
}

/// # Building blocks
///
/// The steps the calls above are made of, each usable on its own: dialling,
/// Happy Eyeballs, TLS and QUIC set-up, version negotiation, pooling,
/// redirects and the cookie and HSTS bookkeeping. A program that only
/// sends requests never needs them.
impl Client {
    /// The TLS configuration this client dials with.
    ///
    /// Built from [`ClientConfig::tls`], [`ClientConfig::roots`] and the
    /// stream-capable [`ClientConfig::versions`] on the first call, and reused
    /// for every dial after it — loading the trust store and building a
    /// context are far more expensive than the per-dial handshake state, so
    /// they are paid once per client rather than once per connection.
    /// Changing the configuration after the first dial does not rebuild it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when no configured version runs over a
    /// stream transport, and otherwise as [`TLSConfig::client`].
    ///
    /// [`TLSConfig::client`]: crate::tls::TLSConfig::client
    #[cfg(feature = "tls")]
    pub fn connector(&self) -> Result<&SslConnector, Error> {
        if let Some(connector) = self.connector.get() {
            return Ok(connector);
        }

        let versions: Vec<Version> = self.config.versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream).collect();
        if versions.is_empty() {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        }

        let mut builder = self.config.tls.client_builder(self.roots()?, &versions, self.config.identity.as_ref())?;

        if self.resumes() {
            let index = Self::session_index()?;
            let sessions = Arc::clone(&self.sessions);
            // Sessions are handed to the callback rather than looked up in
            // BoringSSL's own cache, which a client cannot key by origin.
            builder.set_session_cache_mode(boring::ssl::SslSessionCacheMode::CLIENT | boring::ssl::SslSessionCacheMode::NO_INTERNAL);
            builder.set_new_session_callback(move |ssl, session| {
                if let Some(key) = ssl.ex_data(index) {
                    sessions.put(key, session);
                }
            });
        }

        let connector = builder.build();
        Ok(self.connector.get_or_init(|| connector))
    }

    /// The certificates [`ClientConfig::roots`] trusts, as
    /// [`TLSConfig::trust_store`] takes them: none for the platform store.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when [`ClientConfig::roots`] is an empty list,
    /// which trusts nothing and must not come out as every public authority.
    ///
    /// [`TLSConfig::trust_store`]: crate::tls::TLSConfig::trust_store
    #[cfg(feature = "tls")]
    pub fn roots(&self) -> Result<&[Vec<u8>], Error> {
        match self.config.roots.as_deref() {
            None => Ok(&[]),
            Some([]) => Err(Error::TLS("the configured roots are an empty list, which trusts no certificate".into())),
            Some(roots) => Ok(roots),
        }
    }

    /// Loads the platform's roots, when this client verifies against them,
    /// without blocking the task; see [`PlatformRoots::ready`].
    ///
    /// # Errors
    ///
    /// As [`PlatformRoots::ready`].
    ///
    /// [`PlatformRoots::ready`]: crate::tls::PlatformRoots::ready
    #[cfg(feature = "tls")]
    async fn load_roots(&self) -> Result<(), Error> {
        match self.config.roots {
            None => crate::tls::PlatformRoots::ready().await,
            Some(_) => Ok(()),
        }
    }

    /// Whether TLS sessions are kept and resumed: [`TLSConfig::session_tickets`]
    /// on and [`ClientConfig::max_tls_sessions`] above zero.
    ///
    /// [`TLSConfig::session_tickets`]: crate::tls::TLSConfig::session_tickets
    pub fn resumes(&self) -> bool {
        self.config.tls.session_tickets && self.config.max_tls_sessions > 0
    }

    /// Where a connection notes which authority its sessions belong to, so
    /// the session callback can file them; one slot for the whole process,
    /// made on first use.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TLS`] when BoringSSL has no slot left.
    #[cfg(feature = "tls")]
    pub fn session_index() -> Result<boring::ex_data::Index<boring::ssl::Ssl, String>, Error> {
        static INDEX: std::sync::OnceLock<boring::ex_data::Index<boring::ssl::Ssl, String>> = std::sync::OnceLock::new();

        if let Some(index) = INDEX.get() {
            return Ok(*index);
        }
        let index = boring::ssl::Ssl::new_ex_index::<String>().map_err(Error::tls)?;
        Ok(*INDEX.get_or_init(|| index))
    }

    /// The certificates a QUIC dial verifies the server against.
    ///
    /// Built from [`ClientConfig::roots`] — or the platform store — on the
    /// first call and shared by every QUIC dial after it, the way
    /// [`Client::connector`] is for TCP. The QUIC stack needs a fresh TLS
    /// context for every connection, so the context itself cannot be kept,
    /// but loading the roots is most of its cost, and a store can be shared.
    /// Changing the configuration after the first QUIC dial does not rebuild
    /// it.
    ///
    /// # Errors
    ///
    /// As [`TLSConfig::trust_store`].
    ///
    /// [`TLSConfig::trust_store`]: crate::tls::TLSConfig::trust_store
    #[cfg(feature = "http3")]
    pub fn trust_store(&self) -> Result<&Arc<X509Store>, Error> {
        if let Some(store) = self.trusted.get() {
            return Ok(store);
        }

        let store = Arc::new(crate::tls::TLSConfig::trust_store(self.roots()?)?);
        Ok(self.trusted.get_or_init(|| store))
    }

    /// The ECH configuration list to use for a host, if one was configured.
    ///
    /// A trailing root dot on `host` is ignored where no entry carries it.
    /// Falls back to the `*` entry.
    pub fn ech(&self, host: &str) -> Option<&Vec<u8>> {
        let lists = &self.config.ech;
        lists.get(host).or_else(|| lists.get(host.strip_suffix('.')?)).or_else(|| lists.get("*"))
    }

    /// The identifier given to a connection to this host and port.
    pub fn id(&self, host: &str, target: &Port) -> ConnectionID {
        ConnectionID(Bytes::from(format!("{host}/{target:?}")))
    }

    /// The authority a request over a connection to this host and port carries.
    ///
    /// The scheme comes from [`ClientConfig::secure`], since that is what
    /// decides whether the connection is wrapped in TLS, and the port is
    /// omitted when it is the one that scheme implies. A Unix socket has no
    /// port to name, so the host stands alone.
    pub fn authority(&self, host: &str, target: &Port) -> String {
        let scheme = if self.config.secure { "https" } else { "http" };

        match target {
            Port::UDS(_) => host.to_owned(),
            Port::TCP(port) | Port::QUIC(port) => URL::authority_of(scheme, host, *port),
        }
    }

    /// The finalisation every connection this client makes applies to the
    /// requests it sends.
    ///
    /// This is where `Host` — and so, above HTTP/1.1, `:authority` — comes
    /// from: the client knows what it dialled and the connection does not, so
    /// the client is what tells it.
    pub fn request_finalizer(&self, authority: impl Into<Text>) -> crate::finalizer::RequestFinalizer {
        crate::finalizer::RequestFinalizer::new(Some(authority.into()))
    }

    /// Builds a connection over a transport the caller already has.
    ///
    /// Wraps it in TLS when [`ClientConfig::secure`] is set.
    ///
    /// # Errors
    ///
    /// As [`Client::prior_version`], [`Client::assemble`] and
    /// [`Client::connect_stream_tls`].
    pub async fn connect_stream(&self, host: &str, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        if !self.config.secure {
            return self.assemble(self.prior_version()?, transport, id, authority).await;
        }

        self.connect_stream_tls(host, transport, id, authority).await
    }

    /// Runs the TLS handshake over a transport and builds the negotiated
    /// connection.
    ///
    /// HTTP/3 is filtered out of what is offered, since it needs QUIC.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when HTTP/3 is the only version configured,
    /// or when nothing usable is negotiated, and [`Error::TLS`] when the
    /// handshake fails.
    pub async fn connect_stream_tls(&self, host: &str, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        self.connect_stream_tls_offering(host, transport, id, authority, &self.config.versions).await
    }

    /// [`Client::connect_stream_tls`], offering `versions` by ALPN in place of
    /// [`ClientConfig::versions`].
    ///
    /// # Errors
    ///
    /// As [`Client::connect_stream_tls`].
    pub async fn connect_stream_tls_offering(
        &self,
        host: &str,
        transport: Box<dyn Transport>,
        id: ConnectionID,
        authority: &str,
        versions: &[Version],
    ) -> Result<AnyConnection, Error> {
        let versions: Vec<Version> = versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream).collect();
        if versions.is_empty() {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        }

        #[cfg(not(feature = "tls"))]
        return {
            let _ = (host, transport, id, authority);
            Err(Error::without("tls", "a TLS connection"))
        };

        #[cfg(feature = "tls")]
        {
            if self.connector.get().is_none() {
                self.load_roots().await?;
            }
            let connector = self.connector()?;
            let mut config = connector.configure().map_err(|err| Error::TLS(err.to_string()))?;
            // The connector offers every configured version; this dial may not.
            config.set_alpn_protos(&ALPN::wire(&versions)).map_err(Error::tls)?;

            if let Some(list) = self.ech(host) {
                config.set_ech_config_list(list).map_err(|err| Error::TLS(err.to_string()))?;
            }

            if self.resumes() {
                config.set_ex_data(Self::session_index()?, authority.to_owned());
                if let Some(session) = self.sessions.take(authority) {
                    // SAFETY: every session in `self.sessions` was handed to
                    // the callback `Client::connector` installs on the one
                    // context this client dials with, which `config` comes
                    // from, as `SSL_set_session` requires.
                    unsafe { config.set_session(&session) }.map_err(Error::tls)?;
                }
            }

            let stream = TLSStream::connect(config, host, transport).await?;
            let version = ALPN::negotiated(stream.ssl().selected_alpn_protocol(), &versions)?;
            let security = Security::of(stream.ssl());

            Ok(self.assemble(version, Box::new(stream), id, authority).await?.with_security(security))
        }
    }

    /// Opens a connection over QUIC.
    ///
    /// The addresses the host resolves to are raced the Happy Eyeballs way
    /// ([`Client::race`]), each attempt held to [`Limits::handshake_timeout`],
    /// so an address that never answers costs
    /// [`ClientConfig::connection_attempt_delay`] rather than the whole
    /// handshake timeout. The version is settled before the handshake
    /// rather than after it — the QUIC driver fixes the application first — so
    /// a QUIC port offers the one version it will run, per [`Port::offers`],
    /// and [`Client::dial_quic`] matches over every version rather than
    /// assuming the one that runs over QUIC today.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the host resolves to nothing or the socket
    /// cannot be set up, [`Error::Version`] when no configured version runs
    /// over QUIC, and [`Error::TLS`] when the QUIC handshake fails, or when an
    /// ECH configuration applies to `host` — the QUIC stack offers no way to
    /// encrypt the ClientHello, and dialling anyway would send in the clear
    /// the very name the caller asked to hide. When every address fails, the
    /// last failure is returned.
    pub async fn connect_quic(&self, host: &str, port: u16, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        if !cfg!(feature = "http3") {
            return Err(Error::without("http3", "a QUIC connection"));
        }

        let addresses = self.resolve(host, port).await?;
        self.connect_quic_to(host, &addresses, id, authority).await
    }

    /// [`Client::connect_quic`], over addresses already resolved.
    ///
    /// `host` is still what the certificate is checked against and what is
    /// sent as SNI; `addresses` are raced in the order [`Client::interleave`]
    /// puts them in.
    ///
    /// # Errors
    ///
    /// As [`Client::connect_quic`].
    pub async fn connect_quic_to(&self, host: &str, addresses: &[std::net::SocketAddr], id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        if self.ech(host).is_some() {
            return Err(Error::TLS(format!("ECH is configured for {host}, and HTTP/3 cannot offer it, so the name would be sent in the clear")));
        }

        let port = addresses.first().map_or(0, |address| address.port());
        let versions = Port::QUIC(port).offers(&self.config.versions);
        let Some(version) = versions.first().copied() else {
            return Err(Error::Version("no configured version runs over QUIC".into()));
        };

        #[cfg(not(feature = "http3"))]
        return {
            let _ = (version, id, authority);
            Err(Error::without("http3", "a QUIC connection"))
        };

        #[cfg(feature = "http3")]
        {
            if self.trusted.get().is_none() {
                self.load_roots().await?;
            }

            let failure = || Error::IO(std::io::Error::other(format!("{host} resolved to no address")));
            let attempt = |address| self.dial_quic(host, address, version, &versions, id.clone(), authority);

            Self::race(&Self::interleave(addresses), self.config.connection_attempt_delay, attempt, failure).await
        }
    }

    /// Opens a TCP connection to `host`, racing the addresses it resolves to
    /// the Happy Eyeballs way ([`Client::race`]), with `TCP_NODELAY` set.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the host resolves to nothing or no address
    /// accepts the connection; the last failure is returned.
    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        let addresses = self.resolve(host, port).await?;
        self.dial_tcp_to(host, &addresses).await
    }

    /// [`Client::dial_tcp`], over addresses already resolved.
    ///
    /// # Errors
    ///
    /// As [`Client::dial_tcp`].
    pub async fn dial_tcp_to(&self, host: &str, addresses: &[std::net::SocketAddr]) -> Result<TcpStream, Error> {
        let failure = || Error::IO(std::io::Error::other(format!("{host} resolved to no address")));
        let attempt = |address| async move {
            let transport = TcpStream::connect(address).await?;
            let _ = transport.set_nodelay(true);
            Ok(transport)
        };

        Self::race(&Self::interleave(addresses), self.config.connection_attempt_delay, attempt, failure).await
    }

    /// Orders addresses for [`Client::race`], as RFC 8305 §4 asks.
    ///
    /// The families alternate, starting with the family of the first address
    /// — the resolver's preference — and each family keeps its own order. So
    /// an unreachable family costs one attempt delay at a time rather than
    /// one per address in it.
    pub fn interleave(addresses: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
        let Some(first) = addresses.first() else {
            return Vec::new();
        };

        let preferred = first.is_ipv6();
        let (mut ours, mut others): (std::collections::VecDeque<_>, std::collections::VecDeque<_>) =
            addresses.iter().copied().partition(|address| address.is_ipv6() == preferred);

        let mut ordered = Vec::with_capacity(addresses.len());
        while !ours.is_empty() || !others.is_empty() {
            ordered.extend(ours.pop_front());
            ordered.extend(others.pop_front());
        }

        ordered
    }

    /// Races connection attempts, as RFC 8305 §5 describes.
    ///
    /// One attempt starts with the first address. Each further address is
    /// tried once `delay` seconds pass with no attempt succeeding, or at once
    /// when an attempt fails, so a fast failure (a refused TCP port) loses no
    /// time and a silent address (a blackholed one, or a UDP port nobody
    /// listens on) loses `delay`. The first attempt to succeed wins and every
    /// other one still running is dropped, which abandons it. A `delay` of
    /// zero starts every attempt at once.
    ///
    /// # Errors
    ///
    /// When every attempt fails, the last failure; with no address at all,
    /// what `empty` makes.
    pub async fn race<T, F, A, E>(addresses: &[std::net::SocketAddr], delay: f64, attempt: A, empty: E) -> Result<T, Error>
    where
        A: Fn(std::net::SocketAddr) -> F,
        F: std::future::Future<Output = Result<T, Error>>,
        E: FnOnce() -> Error,
    {
        use std::task::Poll;

        let delay = sync::Timeout::duration(delay);
        let mut addresses = addresses.iter();
        let mut pending: Vec<std::pin::Pin<Box<F>>> = Vec::with_capacity(addresses.len());
        let mut failure = None;

        loop {
            // Each turn starts the next attempt, if there is one: the first
            // at once, the rest when the last turn's wait ended.
            let more = match addresses.next() {
                Some(address) => {
                    pending.push(Box::pin(attempt(*address)));
                    addresses.len() > 0
                }
                None if pending.is_empty() => return Err(failure.unwrap_or_else(empty)),
                None => false,
            };

            // The first attempt to finish, taken out of the race.
            let finished = std::future::poll_fn(|context| {
                for index in 0..pending.len() {
                    if let Poll::Ready(result) = pending[index].as_mut().poll(context) {
                        drop(pending.swap_remove(index));
                        return Poll::Ready(result);
                    }
                }
                Poll::Pending
            });

            // Waits for an attempt to finish, or — while addresses remain —
            // for the delay to pass. A finished attempt is looked at first,
            // so a success is never passed over to start another.
            tokio::select! {
                biased;
                result = finished => match result {
                    Ok(value) => return Ok(value),
                    Err(error) => failure = Some(error),
                },
                // No delay at all starts every attempt at once.
                () = async {
                    if let Some(delay) = delay {
                        tokio::time::sleep(delay).await;
                    }
                }, if more => {}
            }
        }
    }

    /// Opens a QUIC connection to one address of `host`, speaking `version`.
    ///
    /// The host is sent as SNI and the certificate is checked against it,
    /// unless the host is an IP literal: RFC 6066 §3 forbids an address in
    /// SNI, so none is sent, and the certificate is checked against the
    /// address instead.
    ///
    /// # Errors
    ///
    /// As [`Client::connect_quic`].
    #[cfg(feature = "http3")]
    pub async fn dial_quic(
        &self,
        host: &str,
        address: std::net::SocketAddr,
        version: Version,
        versions: &[Version],
        id: ConnectionID,
        authority: &str,
    ) -> Result<AnyConnection, Error> {
        let bind = match address {
            std::net::SocketAddr::V4(_) => std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            std::net::SocketAddr::V6(_) => std::net::SocketAddr::from(([0u16; 8], 0)),
        };

        let udp = tokio::net::UdpSocket::bind(bind).await?;
        udp.connect(address).await?;

        let name = crate::tls::TLSConfig::server_name(host);
        let literal = name.parse::<std::net::IpAddr>().ok();
        let server_name = if literal.is_some() { None } else { Some(name) };

        match version {
            Version::V3_0 => {
                let config = quic::QUICConfig {
                    versions: versions.to_vec(),
                    idle_timeout: self.config.limits.message.read_timeout,
                    handshake_timeout: self.config.limits.message.handshake_timeout,
                    // RFC 9114 §6.1: a server never opens a bidirectional
                    // stream, so a client has none to allow it.
                    max_streams_bidi: Some(0),
                    // SETTINGS_H3_DATAGRAM is advertised, and HTTP/3
                    // Datagrams travel only in QUIC DATAGRAM frames (RFC 9297 §2.1).
                    enable_dgram: true,
                    dgram_queue: self.config.limits.message.max_queued_datagrams as usize,
                    ..quic::QUICConfig::default()
                };
                let resumes = self.resumes();
                let key = authority.to_owned();
                let sessions = Arc::clone(&self.quic_sessions);
                let tls = quic::QUICClientTLS {
                    store: self.trust_store()?.clone(),
                    tls: self.config.tls.clone(),
                    ip: literal,
                    identity: self.config.identity.clone(),
                    session: resumes.then(|| self.quic_sessions.take(authority)).flatten(),
                    sessions: resumes.then(|| Arc::new(move |ticket| sessions.put(&key, ticket)) as Arc<dyn Fn(SessionTicket) + Send + Sync>),
                };

                let session = H3Session::new(self.role()?, id, self.config.limits.message).with_datagrams(config.enable_dgram);
                let (connection, worker) = H3Connection::pair(session);
                let connection = connection.with_request_finalizer(self.request_finalizer(authority));
                let application = ALPNCheckedApplication::new(versions.to_vec(), version, worker);

                quic::QUICDialer::connect(server_name, udp, &config, &tls, application).await?;
                Ok(AnyConnection::H3(connection))
            }

            Version::V1_0 | Version::V1_1 | Version::V2_0 => Err(Error::Version(format!("{version} needs a stream transport"))),
        }
    }

    /// The version to use where nothing can be negotiated.
    ///
    /// A plaintext port and a Unix socket have no ALPN, so the version cannot
    /// be agreed on and has to be settled in advance. One configured version
    /// that runs over a stream is taken as prior knowledge — HTTP/2 that way is
    /// h2c, and [`H2Connection`] sends the preface RFC 9113 §3.4 requires.
    /// Where several are configured, only HTTP/1.x can be assumed of a peer
    /// that was never asked, so the most preferred HTTP/1.x is used.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] when no configured version can be spoken
    /// without negotiating — pinning HTTP/3 alone and then dialling a stream,
    /// for instance. A version the caller pinned is never silently exchanged
    /// for another.
    pub fn prior_version(&self) -> Result<Version, Error> {
        let mut stream = self.config.versions.iter().copied().filter(|version| version.transport() == TransportKind::Stream);

        let Some(first) = stream.next() else {
            return Err(Error::Version("no configured version runs over a stream transport".into()));
        };

        if stream.next().is_none() {
            return Ok(first);
        }

        self.config.versions.iter().copied().find(|version| version.major() == 1).ok_or_else(|| {
            Error::Version(
                "several versions are configured and none of them is HTTP/1.x, which is the only one a peer that cannot negotiate may be assumed to speak"
                    .into(),
            )
        })
    }

    /// Wraps a transport in the connection type for a version.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for [`Version::V3_0`], which cannot run over
    /// a stream transport.
    pub async fn assemble(&self, version: Version, transport: Box<dyn Transport>, id: ConnectionID, authority: &str) -> Result<AnyConnection, Error> {
        let role = self.role()?;
        let finalizer = self.request_finalizer(authority);

        match version {
            Version::V1_0 | Version::V1_1 => {
                let connection = H1Connection::new(transport, role, id, self.config.limits.message)
                    .with_version(version)
                    .with_request_finalizer(finalizer)
                    .with_expect_timeout(self.config.expect_timeout);
                Ok(AnyConnection::H1(connection))
            }
            Version::V2_0 => {
                let connection = H2Connection::new(transport, role, id, self.config.limits.message).with_request_finalizer(finalizer);
                Ok(AnyConnection::H2(connection))
            }
            Version::V3_0 => Err(Error::Version("HTTP/3 needs a QUIC port".into())),
        }
    }

    /// The role every connection this client opens acts in; see
    /// [`ClientConfig::role`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a role that does not send requests.
    pub fn role(&self) -> Result<Role, Error> {
        match self.config.role {
            role if role.is_client() => Ok(role),
            role => Err(Error::Invalid(format!("a client's connections cannot act as {role:?}, which does not send requests"))),
        }
    }

    /// Whether every version on offer runs over QUIC, and so QUIC is the
    /// only transport to dial.
    pub fn only_quic(&self) -> bool {
        !self.config.versions.is_empty() && self.config.versions.iter().all(|version| version.transport() == TransportKind::QUIC)
    }

    /// Upgrades a URL to its secure scheme when the store says the host insists.
    ///
    /// `http` becomes `https` and `ws` becomes `wss`, and a default port of 80
    /// moves to 443. Does nothing when HSTS is off or the host is not stored.
    pub fn apply_hsts(&self, url: &mut URL, now: Instant) {
        if let Some(store) = &self.store
            && matches!(url.scheme.as_str(), "http" | "ws")
            && store.is_known_host(&url.host, now)
        {
            url.scheme = if url.scheme == "http" { "https".to_owned() } else { "wss".to_owned() };
            if url.port == 80 {
                url.port = 443;
            }
        }
    }

    /// The exchanges of [`Client::send_with`]: the request, and the redirects
    /// [`ClientConfig::max_redirects`] lets it follow, each held to `timeout`
    /// seconds up to its response's head.
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    ///
    /// Around each exchange it retries as [`ClientConfig::retry`] allows,
    /// answers a `401` once with [`ClientConfig::credentials`]
    /// ([`Client::challenged`]), unless the request carried those credentials
    /// or the caller's own already, sends a request an alternative answered
    /// `421` once more to the origin (RFC 7838 §6), and asks
    /// [`ClientConfig::redirect_policy`] before following a redirect.
    pub async fn follow(&self, request: Request, timeout: f64) -> Result<Response, Error> {
        let mut url = URL::parse(&request.target)?;
        let mut request = Message::from(request);
        let mut followed = 0;
        let mut retries = 0;
        let mut answered = false;
        let mut diverted = false;

        loop {
            self.apply_hsts(&mut url, Instant::now());

            // Kept before the jar adds its cookies and authentication is
            // added, so a redirect, a retry or an answer to a challenge
            // starts from what the caller sent. The fields are kept apart
            // from the rest, so a request whose body cannot be sent again
            // can still be redirected to a `GET`.
            let method = request.method.unwrap_or(Method::GET);
            let headers = request.headers.clone();
            let kept = request.try_clone();

            let mut sending = request;
            self.authorize(&url, method, &mut sending.headers)?;
            let prompted = !sending.headers.contains("authorization");
            let outcome = self.exchange(&url, sending, timeout).await;

            if let Some(delay) = self.config.retry.delay(method, kept.is_some(), retries, &outcome)
                && let Some(replay) = kept.as_ref().and_then(Message::try_clone)
            {
                drop(outcome);
                tokio::time::sleep(delay).await;
                retries += 1;
                request = replay;
                continue;
            }

            let response = outcome?;

            if !diverted
                && self.misdirected(&url, &response)
                && let Some(replay) = kept.as_ref().and_then(Message::try_clone)
            {
                drop(response);
                diverted = true;
                request = replay;
                continue;
            }

            // The challenge is taken in even when this request cannot be sent
            // again, so that the next one to the origin carries the answer.
            if !answered
                && response.status_code == Some(401)
                && !headers.contains("authorization")
                && self.answers(&url, &response, prompted)?
                && let Some(replay) = kept.as_ref().and_then(Message::try_clone)
            {
                drop(response);
                answered = true;
                request = replay;
                continue;
            }

            if followed >= self.config.max_redirects {
                return Response::try_from(response);
            }

            match Self::redirect(&url, method, &headers, kept.as_ref(), &response) {
                Some((next, onward)) if self.redirect_allowed(&url, &next, &response, method, followed + 1) => {
                    drop(response);
                    url = next;
                    request = onward;
                    followed += 1;
                    retries = 0;
                    answered = false;
                    diverted = false;
                }
                _ => return Response::try_from(response),
            }
        }
    }

    /// Whether [`ClientConfig::redirect_policy`] lets the redirect from
    /// `from` to `to` be followed; `true` with no policy.
    pub fn redirect_allowed(&self, from: &URL, to: &URL, response: &Message, method: Method, hop: u32) -> bool {
        let Some(policy) = &self.config.redirect_policy else {
            return true;
        };
        let redirect = Redirect { from, to, status: response.status_code.unwrap_or(0), method, hop };
        policy(&redirect)
    }

    /// Adds the authentication [`ClientConfig::credentials`] last answered
    /// `url`'s origin with, unless `headers` carries `Authorization`
    /// already. Digest raises its nonce count with each request.
    ///
    /// # Errors
    ///
    /// As [`Digest::authorization`] and [`Digest::cnonce`].
    pub fn authorize(&self, url: &URL, method: Method, headers: &mut Headers) -> Result<(), Error> {
        if headers.contains("authorization") {
            return Ok(());
        }

        let origin = url.http_origin();
        let Some(credentials) = self.credentials.get(&origin) else {
            return Ok(());
        };

        let value = {
            let mut states = Lock::on(&self.authentication);
            let Some(state) = states.get_mut(&origin) else {
                return Ok(());
            };

            match state {
                Authentication::Basic(value) => value.clone(),
                Authentication::Digest { digest, count } => {
                    let Some(next) = count.checked_add(1) else {
                        // Out of nonce counts: ask to be challenged afresh.
                        states.remove(&origin);
                        return Ok(());
                    };
                    *count = next;
                    let cnonce = match digest.algorithm.is_session() {
                        false => Digest::cnonce()?,
                        true => match Lock::on(&self.session_cnonces).entry(origin) {
                            std::collections::hash_map::Entry::Occupied(held) => held.get().clone(),
                            std::collections::hash_map::Entry::Vacant(free) => free.insert(Digest::cnonce()?).clone(),
                        },
                    };
                    digest.authorization(credentials, method.as_str(), &url.target, next, &cnonce)?
                }
            }
        };

        headers.append("authorization", value);
        Ok(())
    }

    /// Takes in a `401`'s challenge for `url`'s origin, to be answered by
    /// [`Client::authorize`]: `true` when [`ClientConfig::credentials`]
    /// holds credentials for the origin and the response offers a scheme
    /// they can answer ([`Challenge::preferred`]). Basic over plaintext is
    /// not taken unless [`ClientConfig::basic_over_plaintext`] allows it.
    ///
    /// # Errors
    ///
    /// As [`Credentials::basic`] and [`Digest::from_challenge`].
    pub fn challenged(&self, url: &URL, response: &Message) -> Result<bool, Error> {
        self.answers(url, response, true)
    }

    /// [`Client::challenged`], where `prompted` says the request answered
    /// with `response` carried no authentication. When it did, a challenge
    /// that has not changed since refuses that authentication, and there is
    /// nothing new to answer it with: RFC 9110 §15.5.2 has the response shown
    /// to the user instead. For Digest, a new nonce or `stale=true` (RFC 7616
    /// §3.3) is a change.
    fn answers(&self, url: &URL, response: &Message, prompted: bool) -> Result<bool, Error> {
        let origin = url.http_origin();
        let Some(credentials) = self.credentials.get(&origin) else {
            return Ok(false);
        };

        let challenges: Vec<Challenge> = response.headers.get_all("www-authenticate").flat_map(Challenge::parse_all).collect();
        let Some(challenge) = Challenge::preferred(&challenges) else {
            return Ok(false);
        };

        let state = match challenge.scheme.as_str() {
            "basic" if url.is_secure() || self.config.basic_over_plaintext => Authentication::Basic(credentials.basic()?),
            "digest" => Authentication::Digest { digest: Digest::from_challenge(challenge)?, count: 0 },
            _ => return Ok(false),
        };

        let mut states = Lock::on(&self.authentication);
        let unchanged = match (states.get(&origin), &state) {
            (Some(Authentication::Basic(held)), Authentication::Basic(value)) => held == value,
            (Some(Authentication::Digest { digest: held, .. }), Authentication::Digest { digest, .. }) => {
                !digest.stale && held.nonce == digest.nonce && held.realm == digest.realm
            }
            _ => false,
        };
        if unchanged && !prompted {
            return Ok(false);
        }

        Lock::on(&self.session_cnonces).remove(&origin);
        states.insert(origin, state);
        Ok(true)
    }

    /// Whether `response` is a `421 (Misdirected Request)` from an
    /// alternative service of `url`'s origin rather than from the origin.
    pub fn misdirected(&self, url: &URL, response: &Message) -> bool {
        response.status_code == Some(421)
            && self.alternatives.is_some()
            && response.connection_id.as_ref().is_some_and(|id| *id != self.id(&url.host, &Port::TCP(url.port)))
    }

    /// Learns the `Alt-Svc` of a response from `url` (RFC 7838 §3), when
    /// [`ClientConfig::alt_svc`] is on and the response came over a secure
    /// connection. A field that does not parse is ignored, as §3 asks, and so
    /// is one on a `421 (Misdirected Request)`, as §6 requires.
    ///
    /// A `421` from an alternative removes it instead (§6), along with the
    /// pooled connections to the origin, any of which may lead to it.
    pub fn learn_alternatives(&self, url: &URL, response: &Message, now: Instant) {
        let Some(cache) = &self.alternatives else {
            return;
        };
        if response.status_code == Some(421) {
            if self.misdirected(url, response) {
                let origin = url.origin();
                let id = response.connection_id.as_ref();
                cache.forget_where(&origin, |service| id == Some(&self.id(service.host.as_deref().unwrap_or(&url.host), &Port::QUIC(service.port))));
                self.pool.forget(&origin);
            }
            return;
        }
        if !url.is_secure() || !response.headers.contains("alt-svc") {
            return;
        }

        let value = response.headers.get_all("alt-svc").collect::<Vec<_>>().join(", ");
        if let Ok(field) = AltSvc::parse(&value) {
            // RFC 7838 §3.1: freshness counts from when the response was
            // generated, which a cache it came through says in `Age`.
            let age = response.headers.get("age").map(str::trim).filter(|age| !age.is_empty() && age.bytes().all(|digit| digit.is_ascii_digit()));
            let age = age.map_or(0, |age| age.parse().unwrap_or(u64::MAX));
            cache.learn(&url.origin(), &field.aged(age), now);
        }
    }

    /// One exchange of [`Client::send`]: the request to `url` on a pooled or
    /// fresh connection, with the cookie and HSTS state read before and learnt
    /// after. It is sent again, on a connection dialled for it and at most
    /// [`Client::MAX_RESENDS`] times, when the server says it did not process
    /// it ([`Client::unprocessed`]), and when a pooled connection turns out to
    /// have gone ([`Client::stale`]) and its method is idempotent; either only
    /// if its body can be sent again. Each attempt is held to `timeout` seconds
    /// up to the response's head, as [`Client::request_within`] holds it.
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn exchange(&self, url: &URL, request: Message, timeout: f64) -> Result<Message, Error> {
        let now = Instant::now();
        let origin = url.origin();
        let mut request = request;

        if let Some(jar) = &self.jar
            && !request.headers.contains("cookie")
            && let Some(cookie) = jar.cookie(url, now)
        {
            request.headers.append("cookie", cookie);
        }

        request.target = Some(Text::from(url.target.as_str()));
        request.security.secure = url.is_secure();

        // A file that cannot be opened fails here, before a connection is
        // involved, rather than as an I/O error on a pooled connection that
        // would be taken for one the server had closed.
        if let Some(Body::File(path)) = &request.body {
            tokio::fs::metadata(path.as_str()).await?;
        }

        let idempotent = request.method.is_some_and(|method| method.is_idempotent());
        let mut pooled = self.pool.take(&origin);
        let mut resends = 0;

        let (connection, response) = loop {
            // Only the first attempt may go over a pooled connection: one sent
            // again goes over a connection of its own, never the one that
            // refused it, which the pool may still be lending.
            let (mut connection, reused) = match pooled.take() {
                Some(connection) => (connection, true),
                None => (self.open(url).await?, false),
            };

            let version = connection.version();
            let may_stale = reused && idempotent;
            let may_refuse = Self::unprocessed_code(version).is_some();
            let replay = (resends < Self::MAX_RESENDS && (may_stale || may_refuse)).then(|| request.try_clone()).flatten();

            request.version = version;
            let error = match self.request_within(&mut connection, request, timeout).await {
                Ok(response) => break (connection, response),
                Err(error) => error,
            };

            match replay {
                Some(replay) if Self::unprocessed(version, &error) || (may_stale && Self::stale(&error)) => {
                    self.abandon(&origin, connection).await;
                    request = replay;
                    resends += 1;
                }
                _ => {
                    match error {
                        Error::Timeout(_) => self.pool.retire(&origin, connection),
                        _ => self.abandon(&origin, connection).await,
                    }
                    return Err(error);
                }
            }
        };

        self.release(&origin, connection, &response).await;
        self.learn_alternatives(url, &response, now);

        if let Some(jar) = &self.jar {
            let set: Vec<&str> = response.headers.get_all("set-cookie").collect();
            if !set.is_empty() {
                jar.learn(url, &set, now);
            }
        }
        if let Some(store) = &self.store
            && let Some(policy) = response.headers.get("strict-transport-security")
        {
            store.learn(&url.host, policy, url.is_secure(), now);
        }

        Ok(response)
    }

    /// Whether a request that failed with `error` on a pooled connection
    /// failed because the connection had gone — closed by the peer while it
    /// sat idle — rather than because of the request.
    ///
    /// Only a closed or broken transport counts. A timeout may mean the
    /// server is still working on the request, and a protocol error that the
    /// response was wrong; sending again on either could act twice.
    pub fn stale(error: &Error) -> bool {
        matches!(error, Error::Closed | Error::IO(_))
    }

    /// The most times [`Client::exchange`] sends one request again. Two: one
    /// for the connection the pool lent, and one for a server that stops taking
    /// requests just as the next is dialled, as one being restarted does. A
    /// server that refuses more than that is overloaded, and is left to
    /// [`ClientConfig::retry`], which waits between attempts.
    pub const MAX_RESENDS: u32 = 2;

    /// Whether a request that failed with `error` over a connection of
    /// `version` is known not to have been processed, so that sending it again
    /// cannot act twice, whatever its method: over HTTP/2 a stream reset with
    /// `REFUSED_STREAM`, or left out by GOAWAY, which the connection reports
    /// with the same code (RFC 9113 §8.7: such requests "have not failed;
    /// clients MAY automatically retry them, even those with non-idempotent
    /// methods"); over HTTP/3 likewise with `H3_REQUEST_REJECTED` (RFC 9114
    /// §4.1.1, §5.2). HTTP/1.x has no way to say so.
    pub fn unprocessed(version: Version, error: &Error) -> bool {
        matches!(error, Error::Stream { code, .. } if Some(*code) == Self::unprocessed_code(version))
    }

    /// The error code by which `version` says a request was not processed, if
    /// it has one; see [`Client::unprocessed`].
    pub fn unprocessed_code(version: Version) -> Option<u64> {
        match version {
            Version::V1_0 | Version::V1_1 => None,
            Version::V2_0 => Some(u64::from(crate::versions::h2::Code::REFUSED_STREAM)),
            #[cfg(feature = "http3")]
            Version::V3_0 => Some(crate::versions::h3::Code::REQUEST_REJECTED),
            #[cfg(not(feature = "http3"))]
            Version::V3_0 => None,
        }
    }

    /// Lets go of a connection an exchange failed on.
    ///
    /// An HTTP/1.x connection is closed: what it reads next may belong to
    /// the failed exchange. An HTTP/2 or HTTP/3 one goes back to the pool,
    /// which keeps it only if it can still carry requests — the failure may
    /// have been one stream's — and lets go of a shared HTTP/2 handle
    /// without closing the connection other requests are on.
    pub async fn abandon(&self, origin: &str, connection: AnyConnection) {
        let mut connection = connection;
        match connection {
            AnyConnection::H1(_) => connection.close().await,
            _ => self.pool.put(origin, connection),
        }
    }

    /// Hands a connection back after an exchange: to the pool when it can
    /// carry another request, and closed otherwise.
    ///
    /// As [`Pool::release`], which this is for the client's own pool.
    pub async fn release(&self, origin: &str, connection: AnyConnection, response: &Message) {
        self.pool.release(origin, connection, response).await;
    }

    /// The URL and request a redirect leads to, or `None` when `response`
    /// is not one this client follows.
    ///
    /// A 301, 302, 303, 307 or 308 with a `Location` is followed (RFC 9110
    /// §15.4), resolved against `url` (§10.2.2) and only to `http` or
    /// `https`. The request is `previous`, what the caller sent the last time,
    /// rewritten as §15.4 asks:
    ///
    /// - The method becomes `GET` on a 303 (a `HEAD` stays `HEAD`), and on a
    ///   301 or 302 that answered a `POST` (§15.4.2, §15.4.3, which allow
    ///   it, as every browser does). The content goes with it: the body,
    ///   trailers and the content-specific fields §15.4 lists, and
    ///   `Expect`, whose only expectation, `100-continue`, may not be sent
    ///   without content (§10.1.1).
    /// - Otherwise the method and content are sent again, which needs a body
    ///   that can be ([`Body::try_clone`]); a streamed one cannot be, and the
    ///   redirect is not followed. `previous` is the request that was sent,
    ///   `None` when it could not be copied; `headers` are its fields, which
    ///   a rewritten request keeps either way.
    /// - Sent to another origin, `Authorization`, `Proxy-Authorization`,
    ///   `Cookie` and `Host` are taken off: they were meant for the origin
    ///   that redirected (§15.4 items 2 and 3). The jar fills in `Cookie`
    ///   again for wherever the request goes.
    pub fn redirect(url: &URL, method: Method, headers: &Headers, previous: Option<&Message>, response: &Message) -> Option<(URL, Message)> {
        let status = response.status_code?;
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return None;
        }

        let location = response.headers.get("location")?;
        let next = url.resolve(location).ok()?;
        if !matches!(next.scheme.as_str(), "http" | "https") {
            return None;
        }

        let rewritten = match (status, method) {
            (303, Method::HEAD) => None,
            (303, _) | (301 | 302, Method::POST) => Some(Method::GET),
            _ => None,
        };

        let mut onward = match (rewritten, previous) {
            (Some(method), _) => {
                let mut onward = Message::request(method, next.target.as_str(), Version::V1_1);
                onward.headers = headers.clone();
                for field in Self::CONTENT_FIELDS {
                    onward.headers.remove(field);
                }
                // RFC 9110 §10.1.1: a client MUST NOT send 100-continue in a
                // request without content, which this one now is.
                onward.headers.remove("expect");
                onward
            }
            (None, Some(previous)) => previous.try_clone()?,
            (None, None) => return None,
        };

        if next.origin() != url.origin() {
            for field in ["authorization", "proxy-authorization", "cookie", "host"] {
                onward.headers.remove(field);
            }
        }

        onward.target = Some(Text::from(next.target.as_str()));
        Some((next, onward))
    }

    /// The content-specific fields RFC 9110 §15.4 item 5 has taken off a
    /// redirected request whose method became `GET` or `HEAD`, with the
    /// framing fields the dropped body was sent with.
    pub const CONTENT_FIELDS: [&'static str; 11] = [
        "content-encoding",
        "content-language",
        "content-location",
        "content-type",
        "content-length",
        "digest",
        "content-digest",
        "repr-digest",
        "last-modified",
        "transfer-encoding",
        "trailer",
    ];
}

/// Per-request settings for [`Client::send_with`], each overriding what the
/// client was configured with for that one request.
///
/// Field sections and query parameters belong to the request itself
/// ([`Request::with_header`], [`Request::with_params`]); this holds what
/// belongs to sending it. `None` takes the client's value.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RequestOptions {
    /// In seconds, how long each exchange may take up to its response's
    /// head (zero waits forever); [`ClientConfig::request_timeout`] when
    /// `None`.
    pub timeout: Option<f64>,
    /// In seconds, how long the whole request may take up to the last octet
    /// of the response body (zero sets no bound);
    /// [`ClientConfig::total_timeout`] when `None`.
    pub total_timeout: Option<f64>,
}

/// A request being put together, sent when it is awaited.
///
/// What [`Client::get`] and the other method calls hand back, so a one-off
/// request can carry fields, query parameters and timeouts without being
/// built by hand. Awaiting it sends it ([`Client::send_with`]):
///
/// ```no_run
/// # async fn example() -> Result<(), soyokaze::Error> {
/// let client = soyokaze::Client::default();
///
/// let mut response = client.get("https://example.com/search").params(&[("q", "soyokaze")]).header("accept", "text/html").timeout(5.0).await?;
/// let text = response.text().await?;
/// # Ok(())
/// # }
/// ```
#[must_use = "a request is sent only once it is awaited"]
pub struct RequestBuilder<'a> {
    client: &'a Client,
    request: Request,
    options: RequestOptions,
}

impl<'a> RequestBuilder<'a> {
    /// `request`, to be sent by `client` with the client's own timeouts.
    pub fn new(client: &'a Client, request: Request) -> Self {
        Self { client, request, options: RequestOptions::default() }
    }

    /// Adds a field, keeping any already under the name; see
    /// [`Request::with_header`].
    pub fn header(mut self, name: impl Into<Text>, value: impl Into<crate::helpers::octets::Octets>) -> Self {
        self.request.headers.append(name, value);
        self
    }

    /// Asks for the response to be sent at `priority` (RFC 9218 §5), in the
    /// `Priority` field, replacing any already set. A priority at the
    /// defaults leaves the field out, which means the same.
    ///
    /// The field is a hint the server may weigh against others. To change
    /// the priority of a response already on its way, hold the connection
    /// and use [`AnyConnection::prioritize`].
    pub fn priority(mut self, priority: crate::priority::Priority) -> Self {
        self.request.headers.remove(crate::priority::Priority::FIELD);
        let value = priority.to_field();
        if !value.is_empty() {
            self.request.headers.append(crate::priority::Priority::FIELD, value);
        }
        self
    }

    /// Adds query parameters to the URL; see [`Request::add_params`].
    pub fn params<N: AsRef<str>, V: AsRef<str>>(mut self, pairs: &[(N, V)]) -> Self {
        self.request.add_params(pairs);
        self
    }

    /// Sets the body, replacing any the method call gave.
    pub fn body(mut self, body: impl Into<Body>) -> Self {
        self.request.body = Some(body.into());
        self
    }

    /// Sets [`RequestOptions::timeout`].
    pub fn timeout(mut self, seconds: f64) -> Self {
        self.options.timeout = Some(seconds);
        self
    }

    /// Sets [`RequestOptions::total_timeout`].
    pub fn total_timeout(mut self, seconds: f64) -> Self {
        self.options.total_timeout = Some(seconds);
        self
    }

    /// The request as it stands.
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// The options as they stand.
    pub fn options(&self) -> RequestOptions {
        self.options
    }

    /// Sends the request; awaiting the builder does the same.
    ///
    /// # Errors
    ///
    /// As [`Client::send_with`].
    pub async fn send(self) -> Result<Response, Error> {
        self.client.send_with(self.request, self.options).await
    }
}

impl<'a> std::future::IntoFuture for RequestBuilder<'a> {
    type Output = Result<Response, Error>;
    type IntoFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Self::Output> + Send + 'a>>;

    /// [`RequestBuilder::send`], boxed so the future has a name.
    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.send())
    }
}
