//! The options a route runs its requests through, and the fixed order they
//! run in.
//!
//! Before the action, in this order:
//!
//! 1. `access`: a denied client is answered `403`.
//! 2. `rate_limit`: a client over its rate is answered `429`.
//! 3. `cors`: a preflight is answered here, before authentication, since a
//!    browser sends a preflight without credentials.
//! 4. `auth`: a request without valid credentials is answered `401`.
//! 5. `max_body_size`: a body declared too large is answered `413`.
//! 6. `request_headers`.
//!
//! After the action, for every response the route sends (including the
//! refusals above):
//!
//! 7. `error_pages`, for responses soyox made itself (and upstream ones
//!    when the proxy intercepts errors).
//! 8. `response_headers`.
//! 9. `cors` fields for an allowed origin.
//! 10. `hsts`, on responses over TLS only (RFC 6797 §7.2).
//! 11. `compression`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use soyokaze::{Body, BodyStream, FileResponse, Headers, Method, Response};

use crate::access::IPAccess;
use crate::auth::BasicAuth;
use crate::compression::{AcceptEncoding, CompressionPolicy};
use crate::config::OptionsSection;
use crate::cors::CORS;
use crate::errors::Place;
use crate::headers::{HeaderRules, HopByHop};
use crate::ratelimit::RateLimiter;
use crate::units::Switch;

/// What the steps after the action need to know of the request, kept
/// before the action takes the request.
#[derive(Debug, Clone)]
pub struct RequestFacts {
    /// The method.
    pub method: Method,
    /// The request's `Origin` and other fields CORS reads.
    pub headers: Headers,
    /// Its `Accept-Encoding`.
    pub accept: AcceptEncoding,
    /// Whether it arrived over TLS.
    pub secure: bool,
}

impl RequestFacts {
    /// The facts of `request`, keeping only the fields the steps read.
    pub fn of(request: &soyokaze::Request) -> Self {
        let mut headers = Headers::new();
        for name in ["origin", "access-control-request-method"] {
            for value in request.headers.get_all(name) {
                headers.append(name, value.to_owned());
            }
        }
        Self { method: request.method, headers, accept: AcceptEncoding::of(&request.headers), secure: request.security.secure }
    }
}

/// A route's options, compiled.
#[derive(Debug, Clone, Default)]
pub struct RouteOptions {
    /// Field changes on the request.
    pub request_headers: Option<HeaderRules>,
    /// Field changes on the response.
    pub response_headers: Option<HeaderRules>,
    /// Address lists.
    pub access: Option<IPAccess>,
    /// The rate limiter, shared by every route that inherits it.
    pub rate_limit: Option<Arc<RateLimiter>>,
    /// Authentication, shared by every route that inherits it.
    pub auth: Option<Arc<BasicAuth>>,
    /// The largest request body; 0 leaves it to the listener.
    pub max_body_size: u64,
    /// Compression.
    pub compression: Option<CompressionPolicy>,
    /// CORS.
    pub cors: Option<CORS>,
    /// The `Strict-Transport-Security` value.
    pub hsts: Option<String>,
    /// Error page files, by status.
    pub error_pages: Arc<HashMap<u16, PathBuf>>,
}

impl RouteOptions {
    /// Compiles `section`, taking each key it leaves out from `inherited`
    /// (the server's options, for a route). A key set to `false` turns the
    /// option off whatever is inherited.
    ///
    /// # Errors
    ///
    /// Returns the first key whose value is not usable.
    pub fn compile(section: &OptionsSection, inherited: Option<&RouteOptions>, place: &Place<'_>) -> Result<Self, crate::errors::ConfigError> {
        let base = inherited.cloned().unwrap_or_default();

        Ok(Self {
            request_headers: Self::pick(&section.request_headers, base.request_headers, HeaderRules::from_section, place, "request_headers")?,
            response_headers: Self::pick(&section.response_headers, base.response_headers, HeaderRules::from_section, place, "response_headers")?,
            access: Self::pick(&section.access, base.access, IPAccess::from_section, place, "access")?,
            rate_limit: Self::pick(&section.rate_limit, base.rate_limit, |value| RateLimiter::from_section(value).map(Arc::new), place, "rate_limit")?,
            auth: Self::pick(&section.auth, base.auth, |value| BasicAuth::from_section(value).map(Arc::new), place, "auth")?,
            max_body_size: section.max_body_size.map_or(base.max_body_size, |size| size.0),
            compression: Self::pick(&section.compression, base.compression, CompressionPolicy::from_section, place, "compression")?,
            cors: Self::pick(&section.cors, base.cors, CORS::from_section, place, "cors")?,
            hsts: Self::pick(&section.hsts, base.hsts, |value| Ok(Self::hsts_value(value)), place, "hsts")?,
            error_pages: Self::pick(&section.error_pages, Some(base.error_pages), Self::error_pages, place, "error_pages")?.unwrap_or_default(),
        })
    }

    /// One option: `inherited` when the route leaves the key out, nothing
    /// when it says `false`, and its own value compiled otherwise.
    ///
    /// # Errors
    ///
    /// Returns the compile error at the key's place.
    pub fn pick<S, T>(
        key: &Option<Switch<S>>,
        inherited: Option<T>,
        compile: impl FnOnce(&S) -> Result<T, String>,
        place: &Place<'_>,
        name: &str,
    ) -> Result<Option<T>, crate::errors::ConfigError> {
        match key {
            None => Ok(inherited),
            Some(Switch::Off) => Ok(None),
            Some(Switch::On(value)) => compile(value).map(Some).map_err(|message| place.key(name).error(message)),
        }
    }

    /// The `Strict-Transport-Security` value a section asks for (RFC 6797
    /// §6.1).
    pub fn hsts_value(section: &crate::config::HSTSSection) -> String {
        let mut value = format!("max-age={}", section.max_age.0 as u64);
        if section.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if section.preload {
            value.push_str("; preload");
        }
        value
    }

    /// The error pages a section lists, each checked to be a readable file.
    ///
    /// # Errors
    ///
    /// Returns a message for a key that is not a 4xx or 5xx status or a file
    /// that cannot be read.
    pub fn error_pages(pages: &std::collections::BTreeMap<String, String>) -> Result<Arc<HashMap<u16, PathBuf>>, String> {
        let mut out = HashMap::new();
        for (status, path) in pages {
            let code: u16 = status.parse().map_err(|_| format!("{status:?} is not a status"))?;
            if !(400..600).contains(&code) {
                return Err(format!("{code}: error pages are for 4xx and 5xx statuses"));
            }
            if !std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
                return Err(format!("{code}: {path:?} is not a readable file"));
            }
            out.insert(code, PathBuf::from(path));
        }
        Ok(Arc::new(out))
    }

    /// Steps 1 to 5: the response that refuses `request`, if one does.
    pub async fn admit(&self, request: &soyokaze::Request, client: Option<std::net::IpAddr>) -> Option<Response> {
        if let Some(access) = &self.access
            && !access.permits(client)
        {
            return Some(Response::new(403));
        }
        if let Some(limiter) = &self.rate_limit
            && !limiter.admit(client, std::time::Instant::now())
        {
            return Some(Response::new(429).with_header("retry-after", limiter.retry_after().to_string()));
        }
        if let Some(cors) = &self.cors
            && CORS::is_preflight(request.method, &request.headers)
        {
            return Some(cors.preflight(&request.headers));
        }
        if let Some(auth) = &self.auth
            && !auth.check(&request.headers).await
        {
            return Some(auth.challenge());
        }
        if self.max_body_size > 0 {
            // A small body may have arrived whole already, whether or not a
            // length was declared.
            let declared = request.headers.get("content-length").and_then(|value| value.trim().parse::<u64>().ok());
            let arrived = request.body.as_ref().and_then(Body::len).map(|length| length as u64);
            if declared.max(arrived).is_some_and(|length| length > self.max_body_size) {
                return Some(Response::new(413).with_header("connection", "close"));
            }
        }
        None
    }

    /// Step 6, once a request is admitted: makes `headers` the ones the
    /// action works with. What the client's `Connection` names goes first,
    /// so it cannot take away what is added here; the credentials soyox
    /// checked go too, since they were for its realm and not an upstream's.
    pub fn prepare(&self, headers: &mut Headers, request_id: Option<(&str, &str)>) {
        HopByHop::remove_named(headers);
        if let Some((name, id)) = request_id {
            headers.set(name.to_owned(), id.to_owned());
        }
        if self.auth.is_some() {
            headers.remove("authorization");
        }
        if let Some(rules) = &self.request_headers {
            rules.apply(headers);
        }
    }

    /// Step 5 for a body of unknown length: `body`, cut off with an error
    /// once more than `max_body_size` octets have come, and the flag that
    /// says it was. The trailer section it ends with goes on with it. A body of known length was already checked by
    /// [`RouteOptions::admit`], and goes as it is.
    pub fn limit_body(&self, body: Option<Body>) -> (Option<Body>, Option<Arc<AtomicBool>>) {
        let limit = self.max_body_size;
        let Some(Body::Stream(stream)) = body else {
            return (body, None);
        };
        if limit == 0 || stream.length().is_some() {
            return (Some(Body::Stream(stream)), None);
        }
        let exceeded = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&exceeded);
        let (sender, limited) = BodyStream::channel(4, None);
        tokio::spawn(async move {
            let Ok(mut reader) = soyokaze::types::BodyReader::new(stream, soyokaze::types::BodyReader::CHUNK_SIZE) else {
                sender.abort("the request body could not be read");
                return;
            };
            let mut received: u64 = 0;
            loop {
                match reader.next(true).await {
                    Ok(soyokaze::types::Piece::Data(data)) => {
                        received += data.len() as u64;
                        if received > limit {
                            flag.store(true, Ordering::Relaxed);
                            sender.abort("the request body is larger than allowed");
                            return;
                        }
                        if sender.send(data).await.is_err() {
                            return;
                        }
                    }
                    Ok(soyokaze::types::Piece::Pending) => {}
                    Ok(soyokaze::types::Piece::End) => {
                        // Set before the sender goes, which is what ends a
                        // stream with no length.
                        if let Some(trailers) = reader.trailers() {
                            let _ = sender.set_trailers(trailers);
                        }
                        return;
                    }
                    Err(_) => {
                        sender.abort("the request body ended early");
                        return;
                    }
                }
            }
        });
        (Some(Body::Stream(limited)), Some(exceeded))
    }

    /// Steps 7 to 11 on `response`. `generated` says whether soyox made the
    /// response (rather than an upstream that is not intercepted), which is
    /// when error pages apply.
    pub async fn finish(&self, facts: &RequestFacts, response: Response, generated: bool) -> Response {
        let mut response = response;
        if generated && let Some(path) = self.error_pages.get(&response.status_code) {
            response = Self::error_page(response, path).await;
        }
        if let Some(rules) = &self.response_headers {
            rules.apply(&mut response.headers);
        }
        if let Some(cors) = &self.cors
            && !CORS::is_preflight(facts.method, &facts.headers)
        {
            cors.apply(&facts.headers, &mut response.headers);
        }
        if let Some(value) = &self.hsts
            && facts.secure
            && !response.headers.contains("strict-transport-security")
        {
            response.headers.set("strict-transport-security", value.as_str());
        }
        if let Some(policy) = &self.compression {
            policy.apply(&mut response, &facts.accept, facts.method == Method::HEAD);
        }
        response
    }

    /// `response` with its content replaced by the file at `path`: the
    /// status and the fields that say something about it (`Allow`,
    /// `WWW-Authenticate`, `Retry-After`, ...) are kept, and those that
    /// described the old content are dropped.
    pub async fn error_page(response: Response, path: &std::path::Path) -> Response {
        let Some(name) = path.to_str() else {
            return response;
        };
        let Ok(stream) = BodyStream::file(name).await else {
            return response;
        };
        let mut response = response;
        for field in ["content-length", "content-encoding", "content-range", "etag", "last-modified", "content-type"] {
            while response.headers.remove(field) {}
        }
        response.headers.set("content-type", FileResponse::content_type(name));
        response.body = Some(Body::Stream(stream));
        response.compression = None;
        response
    }
}
