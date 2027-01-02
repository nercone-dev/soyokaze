//! The Soyokaze handler: choosing the virtual host and route for each
//! request, running it through the route's options and action, and
//! accounting for it in the access log and the metrics.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime};

use soyokaze::api::server::Exchange;
use soyokaze::tunnel::Tunnel;
use soyokaze::{AnyConnection, Body, BodyStream, Connection, Error, Handler, Message, Observation, Request, Response, Shutdown};

use crate::generation::{Action, Generation, ListenerSite, Route, Selection};
use crate::headers::{Forwarding, ForwardingFacts};
use crate::log::AccessRecord;
use crate::metrics::Metrics;
use crate::options::RequestFacts;
use crate::path::RequestPath;
use crate::proxy::{Outbound, ProxyRoute, Relay};
use crate::template::Values;
use crate::upstream::InFlight;
use crate::vhost::HostPattern;

/// The configuration in use, swapped whole by a reload.
#[derive(Debug)]
pub struct State {
    current: RwLock<Arc<Generation>>,
    /// Counters kept across reloads.
    pub metrics: Arc<Metrics>,
}

impl State {
    /// State starting with `generation`.
    pub fn new(generation: Generation, metrics: Arc<Metrics>) -> Self {
        Self { current: RwLock::new(Arc::new(generation)), metrics }
    }

    /// The generation in use now.
    pub fn current(&self) -> Arc<Generation> {
        Arc::clone(&self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Puts `generation` in use for every request from now on, and returns
    /// the one it replaces (which requests already running keep).
    pub fn replace(&self, generation: Generation) -> Arc<Generation> {
        let mut current = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *current, Arc::new(generation))
    }

    /// Writes the logs out, for the end of the process; lines written
    /// afterwards are dropped.
    pub async fn close_logs(&self) {
        let generation = self.current();
        // Waiting for a disk is for the blocking pool.
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(log) = &generation.access_log {
                log.close();
            }
            generation.error_log.close();
        })
        .await;
    }
}

/// What is known of a request before it is routed.
#[derive(Debug, Clone)]
pub struct Context {
    /// The generation answering it.
    pub generation: Arc<Generation>,
    /// The index of its listener.
    pub index: usize,
    /// When it arrived.
    pub started: Instant,
    /// When it arrived, by the wall clock.
    pub time: SystemTime,
    /// The client, through trusted proxies.
    pub client: Option<IpAddr>,
    /// The immediate peer.
    pub peer: Option<IpAddr>,
    /// Whether the peer is a trusted proxy.
    pub peer_trusted: bool,
    /// The host the client named to the trusted proxies, when they said.
    pub original_host: Option<String>,
    /// `https` or `http`, as the client used.
    pub scheme: &'static str,
    /// The host, as virtual hosts compare it.
    pub host: Option<String>,
    /// The `Host` as sent.
    pub host_raw: Option<String>,
    /// The port the host names, or the scheme's.
    pub port: u16,
    /// The request ID.
    pub request_id: Option<String>,
}

impl Context {
    /// The longest request ID taken from a request.
    pub const MAX_REQUEST_ID: usize = 128;

    /// The context of `request` on listener `index`, with the request ID it
    /// goes by.
    pub fn of(generation: Arc<Generation>, index: usize, request: &Request) -> Self {
        let listener = &generation.listeners[index];
        let trusted = &listener.plan.trusted;
        // An IPv4 client of a socket that listens on `[::]` comes as
        // `::ffff:a.b.c.d`; it is the same client, and is named the same way
        // in logs, templates and what goes upstream.
        let peer = request.client.map(|address| address.ip().to_canonical());
        let peer_trusted = trusted.trusts(peer);
        let forwarded = trusted.origin(request);

        let own = if request.security.secure { "https" } else { "http" };
        let scheme = match forwarded.proto.as_deref() {
            Some(proto) if peer_trusted && proto.eq_ignore_ascii_case("https") => "https",
            Some(proto) if peer_trusted && proto.eq_ignore_ascii_case("http") => "http",
            _ => own,
        };
        let host_raw = request.headers.get("host").map(str::to_owned);
        let host = HostPattern::of_request(host_raw.as_deref());
        let port = host_raw.as_deref().and_then(HostPattern::port_of_request).unwrap_or(if scheme == "https" { 443 } else { 80 });

        let settings = &generation.request_id;
        let request_id = settings.enabled.then(|| {
            let incoming =
                request.headers.get(&settings.header).map(str::trim).filter(|id| settings.accept_incoming && Self::valid_request_id(id)).map(str::to_owned);
            incoming.unwrap_or_else(Self::new_request_id)
        });

        Self {
            generation,
            index,
            started: Instant::now(),
            time: SystemTime::now(),
            client: forwarded.address.map(|address| address.to_canonical()),
            peer,
            peer_trusted,
            original_host: forwarded.host,
            scheme,
            host,
            host_raw,
            port,
            request_id,
        }
    }

    /// Whether `id` is a request ID worth keeping: 1 to
    /// [`Context::MAX_REQUEST_ID`] characters of letters, digits and
    /// `-._:`, so that it cannot carry anything into a log.
    pub fn valid_request_id(id: &str) -> bool {
        !id.is_empty() && id.len() <= Self::MAX_REQUEST_ID && id.bytes().all(|octet| octet.is_ascii_alphanumeric() || b"-._:".contains(&octet))
    }

    /// A new request ID: 128 random bits in hexadecimal.
    pub fn new_request_id() -> String {
        let mut octets = [0u8; 16];
        let _ = soyokaze::helpers::random::Random::fill(&mut octets);
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    /// The listener.
    pub fn listener(&self) -> &ListenerSite {
        &self.generation.listeners[self.index]
    }

    /// The field the request ID travels in, and the ID.
    pub fn identification(&self) -> Option<(&str, &str)> {
        self.request_id.as_deref().map(|id| (self.generation.request_id.header.as_str(), id))
    }

    /// The template values for this request.
    pub fn values<'a>(&'a self, path: &'a RequestPath, rest: &'a str) -> Values<'a> {
        Values {
            scheme: self.scheme,
            host: self.host.as_deref().unwrap_or(""),
            port: self.port,
            path: &path.raw,
            query: path.query.as_deref(),
            remote_addr: self.client,
            request_id: self.request_id.as_deref().unwrap_or(""),
            rest,
        }
    }

    /// What is known of the client, for the forwarding fields.
    pub fn forwarding(&self) -> ForwardingFacts {
        ForwardingFacts {
            peer: self.peer,
            peer_trusted: self.peer_trusted,
            fields: self.listener().plan.trusted.fields,
            client: self.client,
            proto: self.scheme,
            host: self.host_raw.clone(),
            original_host: self.original_host.clone(),
        }
    }

    /// What a proxied request carries for `target`.
    pub fn outbound(&self, target: String) -> Outbound {
        Outbound { facts: self.forwarding(), target, client_host: self.host_raw.clone(), via_name: self.generation.via_name.clone() }
    }
}

/// The answer to one request before accounting.
#[derive(Debug)]
pub struct Outcome {
    /// The response.
    pub response: Response,
    /// The upstream server, for a proxied request.
    pub upstream: Option<String>,
    /// The upstream request's count, kept while the response is sent.
    pub in_flight: Option<InFlight>,
}

impl Outcome {
    /// An outcome of `response` alone.
    pub fn of(response: Response) -> Self {
        Self { response, upstream: None, in_flight: None }
    }
}

/// The handler of one listener.
#[derive(Debug, Clone)]
pub struct ListenerHandler {
    /// The listener's index in the configuration.
    pub index: usize,
    /// The configuration in use.
    pub state: Arc<State>,
}

impl ListenerHandler {
    /// Answers `request`: everything but accounting.
    pub async fn route(&self, request: Request, context: &Context) -> Outcome {
        let mut request = request;
        // RFC 9110 §9.3.6: soyox is a gateway, not a forward proxy, and has
        // no tunnel to offer a plain CONNECT (an extended CONNECT for a
        // WebSocket is taken before it gets here).
        if request.method == soyokaze::Method::CONNECT {
            return Outcome::of(Response::new(501));
        }
        // TRACE echoes a request back, credentials and cookies included,
        // which scripts have used to read what they should not; it is not
        // served or forwarded (RFC 9110 §9.3.8 makes it optional).
        if request.method == soyokaze::Method::TRACE {
            return Outcome::of(Response::new(405));
        }
        let listener = context.listener();
        let Some(site) = listener.hosts.find(context.host.as_deref()) else {
            return Outcome::of(Response::new(421));
        };
        let path = match RequestPath::parse(&request.target) {
            Ok(path) => path,
            Err(_) => return Outcome::of(Response::new(400)),
        };

        let facts = RequestFacts::of(&request);
        // A CORS preflight is routed as the request it asks about, so the
        // route that will take that request answers it (before its own
        // method list could refuse the OPTIONS).
        let preflight = crate::cors::CORS::is_preflight(request.method, &request.headers);
        let method = match preflight {
            true => request.headers.get("access-control-request-method").and_then(|method| method.trim().parse().ok()).unwrap_or(request.method),
            false => request.method,
        };
        let route = match site.select(&path.normalized, method, &request.headers) {
            Selection::Route(route) => route,
            // What no route takes is the server's own, and held to its
            // options as a route's requests are to the route's.
            unrouted => {
                let response = match (site.options.admit(&request, context.client).await, unrouted) {
                    (Some(refusal), _) => refusal,
                    (None, Selection::MethodNotAllowed(methods)) => {
                        let allow: Vec<&str> = methods.iter().map(|method| method.as_str()).collect();
                        Response::new(405).with_header("allow", allow.join(", "))
                    }
                    (None, _) => Response::new(404),
                };
                return Outcome::of(site.options.finish(&facts, response, true).await);
            }
        };

        if let Some(refusal) = route.options.admit(&request, context.client).await {
            return Outcome::of(route.options.finish(&facts, refusal, true).await);
        }
        if preflight {
            // A preflight the route has no CORS policy for is a plain
            // OPTIONS to it.
            if !route.methods.as_ref().is_none_or(|methods| methods.contains(&soyokaze::Method::OPTIONS)) {
                let allow: Vec<&str> = route.methods.iter().flatten().map(|method| method.as_str()).collect();
                let response = Response::new(405).with_header("allow", allow.join(", "));
                return Outcome::of(route.options.finish(&facts, response, true).await);
            }
        }
        if let Action::Proxy(proxy) = &route.action {
            Forwarding::screen(proxy.forwarded, &context.forwarding(), &mut request.headers);
        }
        route.options.prepare(&mut request.headers, context.identification());
        let (body, exceeded) = route.options.limit_body(request.body.take());
        request.body = body;

        let rest = route.pattern.rest(&path.normalized);
        let (outcome, generated) = match &route.action {
            Action::Files(files) => {
                let values = context.values(&path, &rest);
                let lookup = if files.strip_prefix { rest.as_ref() } else { path.normalized.as_str() };
                (Outcome::of(files.serve(&request, lookup, &values).await), true)
            }
            Action::Redirect(status, template) => {
                // `$rest` comes from the decoded path; it goes into a URI
                // encoded again, so `%3F` stays a character of the path.
                let rest = RequestPath::encode(&rest);
                let values = context.values(&path, &rest);
                (Outcome::of(Response::new(*status).with_header("location", template.render(&values))), true)
            }
            Action::Respond(fixed) => (Outcome::of(fixed.response()), false),
            Action::Proxy(proxy) => {
                if let Some(answer) = Self::max_forwards(&request) {
                    return Outcome::of(route.options.finish(&facts, answer, true).await);
                }
                let sent = Self::upstream_target(proxy, &path, &rest);
                let proxied = Box::pin(proxy.forward(request, &context.outbound(sent))).await;
                if let Some(error) = &proxied.error {
                    context.generation.error_log.warn(&format!("upstream {:?}: {error}", proxy.group.name));
                }
                let mut outcome = Outcome { response: proxied.response, upstream: proxied.upstream, in_flight: proxied.in_flight };
                if exceeded.as_ref().is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                    outcome.response = Response::new(413).with_header("connection", "close");
                    return Outcome { response: route.options.finish(&facts, outcome.response, true).await, ..outcome };
                }
                let generated = proxy.intercept_errors;
                (outcome, generated)
            }
        };

        let response = route.options.finish(&facts, outcome.response, generated).await;
        Outcome { response, ..outcome }
    }

    /// RFC 9110 §7.6.2: an `OPTIONS` whose `Max-Forwards` is 0 is answered
    /// here rather than forwarded; on any other the field is decremented
    /// as it is forwarded. `None` when the request goes on.
    pub fn max_forwards(request: &Request) -> Option<Response> {
        if request.method != soyokaze::Method::OPTIONS {
            return None;
        }
        let remaining: u64 = request.headers.get("max-forwards")?.trim().parse().ok()?;
        (remaining == 0).then(|| Response::new(204))
    }

    /// The target a proxied request is sent with: the client's, as it was
    /// received, when that means the same as the path routes matched;
    /// otherwise (dot segments, doubled slashes, or a stripped prefix) the
    /// normalized path, encoded again, so the upstream cannot read the path
    /// differently from the way the route was chosen.
    pub fn upstream_target(proxy: &ProxyRoute, path: &RequestPath, rest: &str) -> String {
        if !proxy.strip_prefix && path.is_normal() {
            return path.target();
        }
        let mut target = RequestPath::encode(if proxy.strip_prefix { rest } else { &path.normalized });
        if let Some(query) = &path.query {
            target.push('?');
            target.push_str(query);
        }
        target
    }

    /// The fields every response gets, then the accounting: the access log
    /// line and the metrics, written once the body has been sent.
    pub fn account(&self, context: Context, request: AccessRecord, outcome: Outcome, head: bool, quic: bool) -> Response {
        let generation = &context.generation;
        let listener = context.listener();
        let mut response = outcome.response;

        if let (Some(id), true) = (&context.request_id, generation.request_id.respond) {
            response.headers.set(generation.request_id.header.clone(), id.clone());
        }
        if let Some(name) = &generation.server_header
            && !response.headers.contains("server")
        {
            response.headers.set("server", name.clone());
        }
        if let Some(alt_svc) = &listener.plan.alt_svc
            && !quic
            && !response.headers.contains("alt-svc")
        {
            response.headers.set("alt-svc", alt_svc.clone());
        }

        let mut record = request;
        record.status = response.status_code;
        record.upstream = outcome.upstream;
        let metrics = Arc::clone(&listener.metrics);
        let started = context.started;
        let generation = Arc::clone(&context.generation);
        let in_flight = outcome.in_flight;
        let finish = move |bytes: Option<u64>| {
            let mut record = record;
            record.bytes = bytes;
            record.duration = started.elapsed().as_secs_f64();
            metrics.record(record.status, record.duration);
            if let Some(log) = &generation.access_log {
                log.write(record.to_json());
            }
        };

        match response.body.take() {
            Some(Body::Stream(stream)) if !head => {
                let length = stream.length();
                let (sender, counted) = BodyStream::channel(2, length);
                response.body = Some(Body::Stream(counted));
                tokio::spawn(async move {
                    let _in_flight = in_flight;
                    let mut sent = 0u64;
                    match soyokaze::types::BodyReader::new(stream, soyokaze::types::BodyReader::CHUNK_SIZE) {
                        Ok(mut reader) => loop {
                            match reader.next(true).await {
                                Ok(soyokaze::types::Piece::Data(data)) => {
                                    let size = data.len() as u64;
                                    // A stream with a length ends the moment
                                    // its last octet is read, so the trailer
                                    // section has to be set before then: the
                                    // last piece waits for the source's end.
                                    if length == Some(sent + size) {
                                        match reader.next(true).await {
                                            Ok(soyokaze::types::Piece::End) => {
                                                if let Some(trailers) = reader.trailers() {
                                                    let _ = sender.set_trailers(trailers);
                                                }
                                            }
                                            Ok(_) => {
                                                sender.abort("the body ran past its length");
                                                break;
                                            }
                                            Err(error) => {
                                                sender.abort(error.to_string());
                                                break;
                                            }
                                        }
                                    }
                                    if sender.send(data).await.is_err() {
                                        break;
                                    }
                                    sent += size;
                                }
                                Ok(soyokaze::types::Piece::Pending) => {}
                                Ok(soyokaze::types::Piece::End) => {
                                    if let Some(trailers) = reader.trailers() {
                                        let _ = sender.set_trailers(trailers);
                                    }
                                    break;
                                }
                                Err(error) => {
                                    sender.abort(error.to_string());
                                    break;
                                }
                            }
                        },
                        Err(error) => sender.abort(error.to_string()),
                    }
                    finish(Some(sent));
                });
            }
            body => {
                let bytes = if head { Some(0) } else { body.as_ref().and_then(Body::len).map(|length| length as u64).or(Some(0)) };
                response.body = body;
                finish(bytes);
            }
        }
        response
    }

    /// The access log record for `request`, before it is answered.
    pub fn record(context: &Context, request: &Request) -> AccessRecord {
        let target = match (context.generation.log_query, request.target.split_once('?')) {
            (false, Some((path, _))) => path.to_owned(),
            _ => request.target.to_string(),
        };
        AccessRecord {
            time: Some(context.time),
            listener: context.listener().plan.name.clone(),
            client: context.client,
            method: request.method.as_str().to_owned(),
            target,
            host: context.host.clone(),
            version: request.version.as_str(),
            request_id: context.request_id.clone(),
            ..AccessRecord::default()
        }
    }

    /// Answers one request, accounted.
    pub async fn answer(&self, request: Request) -> Response {
        let context = Context::of(self.state.current(), self.index, &request);
        let record = Self::record(&context, &request);
        let head = request.method == soyokaze::Method::HEAD;
        let quic = request.version == soyokaze::Version::V3_0;
        // Boxed: the route's future (a proxied exchange above all) is large,
        // and held in line it would sit on the connection task's stack.
        let outcome = Box::pin(self.route(request, &context)).await;
        self.account(context, record, outcome, head, quic)
    }

    /// The proxy route that would take `request` as a WebSocket tunnel,
    /// with the context and the paths, or `None` when no such route does.
    pub fn tunnel_route<'a>(context: &'a Context, request: &Request) -> Option<(&'a Route, &'a ProxyRoute, RequestPath)> {
        // Only WebSocket is tunnelled. Any other upgrade (`h2c`, say) is
        // answered as the plain request it also is, with `Upgrade` removed
        // as the connection-specific field it is (RFC 9110 §7.8).
        if !request.tunnel_protocol().is_some_and(|protocol| protocol.eq_ignore_ascii_case("websocket")) {
            return None;
        }
        // A handshake has no content (RFC 6455 §4.1), and a tunnel would
        // have nowhere to send it: such a request is answered as the plain
        // one it also is. (An extended CONNECT's body is the tunnel.)
        if request.version == soyokaze::Version::V1_1 && request.body.is_some() {
            return None;
        }
        let site = context.listener().hosts.find(context.host.as_deref())?;
        let path = RequestPath::parse(&request.target).ok()?;
        let method = match request.version {
            soyokaze::Version::V1_1 => request.method,
            _ => soyokaze::Method::GET,
        };
        let Selection::Route(route) = site.select(&path.normalized, method, &request.headers) else {
            return None;
        };
        match &route.action {
            Action::Proxy(proxy) if proxy.websocket => Some((route, proxy, path)),
            _ => None,
        }
    }

    /// Answers a request that asks for a tunnel: proxied to the upstream as
    /// a WebSocket when its route is a proxy that allows it, and answered
    /// as any other request otherwise.
    pub async fn tunnel(self: Arc<Self>, connection: AnyConnection, message: Message, shutdown: Option<Shutdown>) -> Exchange {
        let stream_id = message.stream_id;
        if message.method.is_none() || message.target.is_none() {
            return Exchange::answer(self, connection, message, shutdown).await;
        }
        let Ok(mut request) = Request::try_from(message) else {
            return Exchange::Stop(Some(connection));
        };
        let context = Context::of(self.state.current(), self.index, &request);

        let Some((route, proxy, path)) = Self::tunnel_route(&context, &request) else {
            let mut message = Message::from(request);
            message.stream_id = stream_id;
            return Exchange::answer(self, connection, message, shutdown).await;
        };

        let mut record = Self::record(&context, &request);
        let facts = RequestFacts::of(&request);
        let mut connection = connection;

        let refusal = route.options.admit(&request, context.client).await;
        Forwarding::screen(proxy.forwarded, &context.forwarding(), &mut request.headers);
        route.options.prepare(&mut request.headers, context.identification());
        let rest = route.pattern.rest(&path.normalized);
        let sent = Self::upstream_target(proxy, &path, &rest);
        let mut message = Message::from(request);
        message.stream_id = stream_id;

        let opened = match refusal {
            Some(refusal) => Err(Box::new((route.options.finish(&facts, refusal, true).await, None, None))),
            None => Box::pin(proxy.open_tunnel(&message, &context.outbound(sent))).await,
        };

        let (upstream, up_early, up_response, label, in_flight) = match opened {
            Ok(opened) => opened,
            Err(refused) => {
                let (response, label, error) = *refused;
                if let Some(error) = &error {
                    context.generation.error_log.warn(&format!("upstream {:?}: {error}", proxy.group.name));
                }
                let response = route.options.finish(&facts, response, proxy.intercept_errors).await;
                let outcome = Outcome { response, upstream: label, in_flight: None };
                let response = self.account(context, record, outcome, false, message.version == soyokaze::Version::V3_0);
                return match connection.respond(&message, response).await {
                    Ok(()) if connection.reusable() => Exchange::Continue(connection),
                    _ => Exchange::Stop(Some(connection)),
                };
            }
        };

        let Ok(answer) = ProxyRoute::tunnel_response(&message, &up_response) else {
            return Exchange::Stop(Some(connection));
        };
        record.status = answer.status_code.unwrap_or(0);
        record.upstream = Some(label);
        record.duration = context.started.elapsed().as_secs_f64();
        context.listener().metrics.record(record.status, record.duration);
        if let Some(log) = &context.generation.access_log {
            log.write(record.to_json());
        }

        let idle = proxy.timeouts.idle;
        drop(context);
        match connection.accept_tunnel(&mut message, answer).await {
            Ok((downstream, down_early)) => {
                Relay::run(downstream, down_early, upstream, up_early, idle, shutdown).await;
                drop(in_flight);
            }
            Err(_) => return Exchange::Stop(None),
        }
        Exchange::Stop(None)
    }

    /// Answers one message: as a tunnel when it asks for one, and through
    /// the library's exchange otherwise.
    pub async fn exchange(self: Arc<Self>, connection: AnyConnection, message: Message, shutdown: Option<Shutdown>) -> Exchange {
        match Tunnel::requested(&message).is_some() {
            true => Box::pin(self.tunnel(connection, message, shutdown)).await,
            false => Exchange::answer(self, connection, message, shutdown).await,
        }
    }

    /// Runs one connection: Soyokaze's default loop
    /// ([`Exchange::run`]), except that a request asking for a tunnel is
    /// offered to [`ListenerHandler::tunnel`] first. The loop is kept step
    /// for step with the library's, so a connection behaves the same way
    /// whichever path its requests take.
    pub async fn serve(self: Arc<Self>, connection: AnyConnection) {
        let mut connection = connection;
        let mut shutdown = Shutdown::current();
        let observation = Observation::current();
        let mut streams = tokio::task::JoinSet::new();

        loop {
            while streams.try_join_next().is_some() {}

            let message = match Shutdown::receive(&mut shutdown, &mut connection).await {
                Some(Ok(message)) => message,
                Some(Err(Error::Stream { .. })) => continue,
                Some(Err(_)) | None => break,
            };

            if let Some(shared) = connection.share() {
                let guard = message.stream_id.and_then(|stream_id| shared.guard(stream_id));
                let handler = Arc::clone(&self);
                let signal = shutdown.clone();
                let observation = observation.clone();
                let exchange = async move {
                    let mut guard = guard;
                    Observation::scope(observation, handler.exchange(shared, message, signal)).await;
                    if let Some(guard) = &mut guard {
                        guard.disarm();
                    }
                };
                match shutdown.clone() {
                    Some(signal) => streams.spawn(Box::pin(signal.scope(exchange))),
                    None => streams.spawn(Box::pin(exchange)),
                };
                continue;
            }

            match Box::pin(Arc::clone(&self).exchange(connection, message, shutdown.clone())).await {
                Exchange::Continue(kept) if kept.reusable() => connection = kept,
                Exchange::Continue(kept) | Exchange::Stop(Some(kept)) => {
                    connection = kept;
                    break;
                }
                Exchange::Stop(None) => return,
            }
        }

        if !streams.is_empty() {
            connection.close().await;
        }
        while streams.join_next().await.is_some() {}
        connection.close().await;
    }
}

impl Handler for ListenerHandler {
    async fn on_request(&self, request: Request) -> Response {
        self.answer(request).await
    }

    fn on_connection(self: Arc<Self>, connection: AnyConnection) -> impl std::future::Future<Output = ()> + Send {
        self.serve(connection)
    }
}
