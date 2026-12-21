//! Proxying a request to an upstream group, and relaying a tunnel.
//!
//! A request goes upstream with its own body streamed into the upstream
//! connection, and the response comes back with its body streamed out of
//! it: neither is ever held whole. The connection-specific fields of each
//! hop are removed both ways (RFC 9110 §7.6.1), the forwarding fields are
//! written as configured, and `Via` is added (§7.6.3).
//!
//! A request is sent to another server after a failure only when that
//! cannot make the request happen twice:
//!
//! - when nothing was sent (the connection could not be opened), whatever
//!   the method;
//! - when the request is idempotent (RFC 9110 §9.2.2) and its body can be
//!   sent again, after the connection failed;
//! - never after the response timeout passed: the server may still be
//!   acting on it.
//!
//! A pooled connection the server had closed while it sat idle is not held
//! against the server; the request is sent again on a fresh connection when
//! it is idempotent, as RFC 9112 §9.3.1 allows.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use soyokaze::versions::common::Buffer;
use soyokaze::versions::Transport;
use soyokaze::{Body, Connection, Error, Headers, Interim, Message, Method, Response, Version};
use soyokaze::tunnel::Tunnel;
use soyokaze::websocket::Upgrade;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::{ForwardedMode, ProxySection};
use crate::headers::{Forwarding, ForwardingFacts, HopByHop, Via};
use crate::upstream::{InFlight, Timeouts, UpstreamGroup};

/// What a proxied request carries beyond the request itself.
#[derive(Debug, Clone, Default)]
pub struct Outbound {
    /// What is known of the client.
    pub facts: ForwardingFacts,
    /// The target to send: path and query.
    pub target: String,
    /// The `Host` the client sent, as it sent it.
    pub client_host: Option<String>,
    /// The name soyox goes by in `Via`.
    pub via_name: String,
}

/// The outcome of proxying a request.
#[derive(Debug)]
pub struct Proxied {
    /// The response to send back.
    pub response: Response,
    /// The server that answered, when one did.
    pub upstream: Option<String>,
    /// The request's count against that server, to keep for as long as its
    /// response is being sent.
    pub in_flight: Option<InFlight>,
    /// Why no server answered, for the error log.
    pub error: Option<String>,
}

/// A route that proxies.
#[derive(Debug, Clone)]
pub struct ProxyRoute {
    /// The upstream.
    pub group: Arc<UpstreamGroup>,
    /// Whether the route's prefix is taken off the path sent.
    pub strip_prefix: bool,
    /// Whether the client's `Host` is sent on.
    pub preserve_host: bool,
    /// A `Host` sent instead.
    pub host: Option<String>,
    /// The forwarding fields written.
    pub forwarded: ForwardedMode,
    /// Whether `Via` goes on requests.
    pub via: bool,
    /// Whether `Via` goes on responses.
    pub via_response: bool,
    /// Whether WebSocket upgrades are proxied.
    pub websocket: bool,
    /// Whether error pages replace upstream error bodies.
    pub intercept_errors: bool,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Further servers tried after a failure that allows it.
    pub retries: u32,
}

impl ProxyRoute {
    /// How many interim responses an upstream may send before its final
    /// one.
    pub const MAX_INTERIM: u32 = 8;

    /// The route a section configures, against `group`.
    ///
    /// # Errors
    ///
    /// Returns a message for a `host` that is not a valid field value.
    pub fn from_section(section: &ProxySection, group: Arc<UpstreamGroup>) -> Result<Self, String> {
        if let Some(host) = &section.host
            && (host.is_empty() || host.bytes().any(|octet| octet <= b' ' || octet == 0x7f || octet == b'/'))
        {
            return Err(format!("host {host:?} is not an authority"));
        }
        let timeouts = group.timeouts.overlaid(&section.timeouts);
        timeouts.check()?;
        Ok(Self {
            retries: section.retries.unwrap_or(group.retries),
            group,
            strip_prefix: section.strip_prefix,
            preserve_host: section.preserve_host,
            host: section.host.clone(),
            forwarded: section.forwarded,
            via: section.via,
            via_response: section.via_response,
            websocket: section.websocket,
            intercept_errors: section.intercept_errors,
            timeouts,
        })
    }

    /// The fields a request leaves for the upstream with: the client's,
    /// less the connection-specific ones, with `Host`, the forwarding
    /// fields and `Via` as configured.
    pub fn outbound_headers(&self, headers: &Headers, version: Version, outbound: &Outbound) -> Headers {
        let mut headers = headers.clone();
        let trailers = HopByHop::accepts_trailers(&headers);
        HopByHop::remove(&mut headers);
        if trailers {
            headers.set("te", "trailers");
        }
        let host = match (&self.host, self.preserve_host, &outbound.client_host) {
            (Some(host), _, _) => Some(host.clone()),
            (None, true, Some(host)) => Some(host.clone()),
            _ => None,
        };
        while headers.remove("host") {}
        if let Some(host) = host {
            headers.set("host", host);
        }
        if let Some(remaining) = headers.get("max-forwards").and_then(|value| value.trim().parse::<u64>().ok()) {
            headers.set("max-forwards", remaining.saturating_sub(1).to_string());
        }
        Forwarding::apply(self.forwarded, &outbound.facts, &mut headers);
        if self.via {
            Via::append(&mut headers, version, &outbound.via_name);
        }
        headers
    }

    /// The response from an upstream as it goes back: its own
    /// connection-specific fields removed, `Via` added when configured.
    pub fn inbound(&self, message: Message, via_name: &str) -> Response {
        let version = message.version;
        let mut response = match Response::try_from(message) {
            Ok(response) => response,
            Err(_) => return Self::failure(502),
        };
        HopByHop::remove(&mut response.headers);
        // An upstream's alternative services are its own, not reachable
        // through soyox; soyox announces its own where it has any.
        while response.headers.remove("alt-svc") {}
        if self.via_response {
            Via::append(&mut response.headers, version, via_name);
        }
        response.compression = None;
        response
    }

    /// The response soyox sends when the upstream could not answer: `502`
    /// (RFC 9110 §15.6.3) or `504` (§15.6.5).
    pub fn failure(status: u16) -> Response {
        soyokaze::PlainTextResponse::new(format!("{status} {}\n", soyokaze::Status::reason(status))).with_status_code(status)
    }

    /// Where an upstream's interim (1xx) responses go: on to `client`, the
    /// client's own request's, as each arrives, as RFC 9110 §15.2 requires
    /// of a proxy, less its connection-specific fields. `None` where the
    /// client has nowhere to take them (an HTTP/1.0 client, §15.2).
    ///
    /// `100` is not passed on: soyox's own connection sends the client its
    /// `100 Continue` when the body is first read, which answers the
    /// client's expectation, and the upstream's would be a second one.
    /// `101` belongs to the tunnel path, and an `Interim` refuses it.
    pub fn relay_interim(client: Option<Interim>) -> Option<Interim> {
        let client = client?;
        Some(Interim::hook(move |response| {
            if response.status_code == 100 {
                return;
            }
            let mut response = response;
            HopByHop::remove(&mut response.headers);
            // Queued, not awaited: the connection reading the upstream must
            // go on reading, and the client's connection sends what is
            // queued before the final response.
            let _ = client.post(response);
        }))
    }

    /// Sends `request` upstream and returns the response, following the
    /// retry rules in the module's documentation.
    ///
    /// The upstream's interim responses go on to the client as they arrive
    /// ([`ProxyRoute::relay_interim`]), and a trailer section goes on in
    /// each direction: with the body when it arrived whole, at the end of
    /// the stream when it is still arriving.
    pub async fn forward(&self, request: soyokaze::Request, outbound: &Outbound) -> Proxied {
        let mut request = request;
        let headers = self.outbound_headers(&request.headers, request.version, outbound);
        let method = request.method;
        let interim = Self::relay_interim(request.interim.take());
        let trailers = request.trailers.take();
        let mut body = request.body.take();
        let replayable = body.as_ref().is_none_or(|body| body.try_clone().is_some());
        let idempotent = method.is_idempotent();

        let mut tried = Vec::new();
        let mut attempts = 0;
        let mut stale_retried = false;
        let mut failure = 502;
        let mut reason = String::from("no server was available");

        while attempts <= self.retries {
            let Some(index) = self.group.pick(&tried) else {
                break;
            };
            tried.push(index);
            let in_flight = InFlight::new(Arc::clone(&self.group), index);
            let peer = &self.group.peers[index];

            let (mut connection, reused) = match self.group.connection(index, self.timeouts, false).await {
                Ok(opened) => opened,
                Err(error) => {
                    // Nothing was sent: any request may go to another server.
                    self.group.failed(index);
                    failure = if matches!(error, Error::Timeout(_)) { 504 } else { 502 };
                    reason = format!("{}: connecting: {error}", peer.address.label());
                    attempts += 1;
                    continue;
                }
            };

            let mut message = Message::request(method, outbound.target.as_str(), connection.version());
            message.headers = headers.clone();
            // RFC 9110 §10.1.4: TE is for the next hop alone, and HTTP/1.1
            // says so in Connection; HTTP/2 and HTTP/3 have no Connection.
            if connection.version().major() == 1 && message.headers.contains("te") {
                message.headers.append("connection", "te");
            }
            message.security.secure = peer.address.secure;
            message.interim = interim.clone();
            message.trailers = trailers.clone();
            message.body = match replayable {
                true => body.as_ref().and_then(Body::try_clone),
                false => body.take(),
            };

            let sending = connection.request(message, Self::MAX_INTERIM);
            match soyokaze::helpers::sync::Timeout::within(self.timeouts.response, sending).await {
                Ok(Ok(response)) => {
                    self.group.succeeded(index);
                    self.group.release(index, self.timeouts, connection, &response).await;
                    return Proxied { response: self.inbound(response, &outbound.via_name), upstream: Some(peer.address.label()), in_flight: Some(in_flight), error: None };
                }
                Ok(Err(Error::Timeout(_))) => {
                    // The connection's own receive timeout, which is the
                    // response timeout: the server may still be acting on
                    // the request, so it is not sent again.
                    self.group.abandon(index, self.timeouts, connection).await;
                    self.group.failed(index);
                    let error = Some(format!("{}: no response within {} s", peer.address.label(), self.timeouts.response));
                    return Proxied { response: Self::failure(504), upstream: Some(peer.address.label()), in_flight: None, error };
                }
                Ok(Err(error)) => {
                    self.group.abandon(index, self.timeouts, connection).await;
                    reason = format!("{}: {error}", peer.address.label());
                    let stale = reused && !stale_retried && matches!(error, Error::Closed | Error::IO(_));
                    if stale {
                        // The server closed an idle connection; try it again
                        // on a fresh one, once, without counting it as a
                        // failure.
                        stale_retried = true;
                        tried.pop();
                    } else {
                        // A body streamed from the client can fail on the
                        // client's side (it went away, it was too large),
                        // which is not the server's fault; such a failure
                        // is not held against it.
                        if replayable {
                            self.group.failed(index);
                        }
                        attempts += 1;
                    }
                    failure = 502;
                    if !(idempotent && replayable) {
                        break;
                    }
                }
                Err(_) => {
                    self.group.abandon(index, self.timeouts, connection).await;
                    self.group.failed(index);
                    let error = Some(format!("{}: no response within {} s", peer.address.label(), self.timeouts.response));
                    return Proxied { response: Self::failure(504), upstream: Some(peer.address.label()), in_flight: None, error };
                }
            }
        }

        Proxied { response: Self::failure(failure), upstream: None, in_flight: None, error: Some(reason) }
    }

    /// Opens the upstream side of a WebSocket tunnel for `request` (an
    /// HTTP/1.1 upgrade, or an HTTP/2 or HTTP/3 extended `CONNECT`, RFC 8441
    /// and RFC 9220), always over HTTP/1.1 upstream.
    ///
    /// An HTTP/1.1 client's handshake fields go through untouched, so the
    /// key, subprotocol and extensions are negotiated end to end. For an
    /// extended `CONNECT`, which has no key, a key is made here and the
    /// upstream's `Sec-WebSocket-Accept` is checked against it (RFC 6455
    /// §4.1). WebSocket frames are the same in all three, so once both sides
    /// are open the tunnel relays octets.
    ///
    /// Returns the upstream transport, any octets already read past the
    /// response, the upstream's response, the server's label and the
    /// tunnel's count against it (to hold for the tunnel's life); or the
    /// response to send instead (the upstream's own refusal, or a `502`).
    pub async fn open_tunnel(&self, request: &Message, outbound: &Outbound) -> Result<(Box<dyn Transport>, Option<Buffer>, Message, String, InFlight), Box<(Response, Option<String>)>> {
        let protocol = Tunnel::requested(request).unwrap_or("").to_owned();
        if !protocol.eq_ignore_ascii_case("websocket") {
            return Err(Box::new((Response::new(501), None)));
        }

        let mut headers = self.outbound_headers(&request.headers, request.version, outbound);
        // A tunnel carries no trailer sections, and `Connection` below names
        // the upgrade alone, so a TE would go out unannounced (RFC 9110
        // §10.1.4).
        while headers.remove("te") {}
        headers.set("connection", "Upgrade");
        headers.set("upgrade", "websocket");
        let generated = match request.version {
            Version::V1_1 => None,
            _ => {
                let mut nonce = [0; 16];
                if soyokaze::helpers::random::Random::fill(&mut nonce).is_err() {
                    return Err(Box::new((Self::failure(502), None)));
                }
                let key = soyokaze::codecs::base64::Base64::encode(&nonce);
                headers.set("sec-websocket-key", key.clone());
                headers.set("sec-websocket-version", "13");
                Some(key)
            }
        };

        // Connecting sends nothing, so a server that cannot be reached is
        // passed over for the next, as for any request.
        let mut tried = Vec::new();
        let mut failure = (Self::failure(502), None);
        let (index, mut connection, in_flight) = loop {
            if tried.len() > self.retries as usize {
                return Err(Box::new(failure));
            }
            let Some(index) = self.group.pick(&tried) else {
                return Err(Box::new(failure));
            };
            tried.push(index);
            let in_flight = InFlight::new(Arc::clone(&self.group), index);
            match self.group.connection(index, self.timeouts, true).await {
                Ok((connection, _)) => break (index, connection, in_flight),
                Err(error) => {
                    self.group.failed(index);
                    let status = if matches!(error, Error::Timeout(_)) { 504 } else { 502 };
                    failure = (Self::failure(status), Some(self.group.peers[index].address.label()));
                }
            }
        };
        let peer = &self.group.peers[index];
        let label = peer.address.label();

        let mut message = Message::request(Method::GET, outbound.target.as_str(), Version::V1_1);
        message.headers = headers;
        message.security.secure = peer.address.secure;

        let exchange = async {
            connection.send(message).await?;
            connection.receive().await
        };
        let mut response = match soyokaze::helpers::sync::Timeout::within(self.timeouts.response, exchange).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => {
                self.group.failed(index);
                connection.close().await;
                return Err(Box::new((Self::failure(502), Some(label))));
            }
            Err(_) => {
                self.group.failed(index);
                connection.close().await;
                return Err(Box::new((Self::failure(504), Some(label))));
            }
        };
        self.group.succeeded(index);

        if response.status_code != Some(101) {
            self.group.release(index, self.timeouts, connection, &response).await;
            // A 2xx to an extended CONNECT opens a tunnel (RFC 9110 §9.3.6,
            // RFC 8441 §5), which an upstream that ignored the upgrade did
            // not mean.
            if request.version != Version::V1_1 && response.status_code.is_some_and(|status| (200..300).contains(&status)) {
                return Err(Box::new((Self::failure(502), Some(label))));
            }
            return Err(Box::new((self.inbound(response, &outbound.via_name), Some(label))));
        }

        let accepted = Tunnel::verify_response(&response, "websocket").is_ok()
            && generated.as_ref().is_none_or(|key| response.headers.get("sec-websocket-accept").is_some_and(|accept| accept.trim() == Upgrade::accept_key(key)));
        if !accepted {
            connection.close().await;
            return Err(Box::new((Self::failure(502), Some(label))));
        }

        match connection.into_transport(&mut response) {
            Ok((transport, buffered)) => Ok((transport, buffered, response, label, in_flight)),
            Err(_) => Err(Box::new((Self::failure(502), Some(label)))),
        }
    }

    /// The answer that opens the client's side of a tunnel whose upstream
    /// answered `upstream`: `101` with the upstream's handshake fields over
    /// HTTP/1.1, `200` with its subprotocol and extensions above it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `request` asks for no tunnel.
    pub fn tunnel_response(request: &Message, upstream: &Message) -> Result<Message, Error> {
        let mut response = Tunnel::response(request)?;
        let names: &[&str] = match request.version {
            Version::V1_1 => &["sec-websocket-accept", "sec-websocket-protocol", "sec-websocket-extensions"],
            _ => &["sec-websocket-protocol", "sec-websocket-extensions"],
        };
        for name in names {
            for value in upstream.headers.get_all(name) {
                response.headers.append(*name, value.to_owned());
            }
        }
        Ok(response)
    }
}

/// Relaying octets both ways between two transports.
pub struct Relay;

impl Relay {
    /// The size of each read.
    pub const CHUNK: usize = 16 * 1024;
    /// The longest idle timeout taken; anything longer is this long.
    pub const MAX_IDLE: Duration = Duration::from_secs(365 * 86_400);

    /// Relays between `a` and `b` until both directions have ended, nothing
    /// has passed either way for `idle` seconds (zero waits for ever), or
    /// `shutdown` signals. The two directions run independently, so one
    /// side that stops reading holds up only what is sent to it. Octets one
    /// side had already read past its handshake (`a_early` read from `a`)
    /// are delivered to the other side first. When one side ends its
    /// writing, the other's writing half is shut down, and the other
    /// direction carries on.
    pub async fn run(a: Box<dyn Transport>, a_early: Option<Buffer>, b: Box<dyn Transport>, b_early: Option<Buffer>, idle: f64, shutdown: Option<soyokaze::Shutdown>) {
        let (a_read, a_write) = tokio::io::split(a);
        let (b_read, b_write) = tokio::io::split(b);
        let idle = soyokaze::helpers::sync::Timeout::duration(idle).map(|idle| idle.min(Self::MAX_IDLE));
        let start = tokio::time::Instant::now();
        let activity = AtomicU64::new(0);

        let early = |buffer: Option<Buffer>| buffer.map(|buffer| Bytes::copy_from_slice(buffer.as_slice())).unwrap_or_default();
        let both = async { tokio::join!(Self::copy(a_read, b_write, early(a_early), &activity, start), Self::copy(b_read, a_write, early(b_early), &activity, start)) };
        let watchdog = async {
            let Some(idle) = idle else {
                return std::future::pending::<()>().await;
            };
            loop {
                let seen = activity.load(Ordering::Relaxed);
                tokio::time::sleep_until(start + Duration::from_millis(seen) + idle).await;
                if activity.load(Ordering::Relaxed) == seen {
                    return;
                }
            }
        };
        let mut shutdown = shutdown;
        let stopping = async {
            match &mut shutdown {
                Some(signal) => signal.wait().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = both => {}
            () = watchdog => {}
            () = stopping => {}
        }
    }

    /// One direction of [`Relay::run`]: `early`, then everything `from`
    /// sends, to `to`, noting the time of each piece in `activity`
    /// (milliseconds since `start`). Shuts `to` down when `from` ends.
    pub async fn copy<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(from: R, to: W, early: Bytes, activity: &AtomicU64, start: tokio::time::Instant) {
        let (mut from, mut to) = (from, to);
        if !early.is_empty() && (to.write_all(&early).await.is_err() || to.flush().await.is_err()) {
            return;
        }
        let mut buffer = vec![0; Self::CHUNK];
        loop {
            let count = match from.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    let _ = to.shutdown().await;
                    return;
                }
                Ok(count) => count,
            };
            activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
            if to.write_all(&buffer[..count]).await.is_err() || to.flush().await.is_err() {
                return;
            }
            activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }
}
