//! The fields an endpoint fills in for itself just before a message goes out.
//!
//! [`ResponseFinalizer`] and [`RequestFinalizer`] are the pair: every
//! connection holds one of each and applies both on the way out, and each does
//! nothing for the role and the kind of message that is not its own. A server
//! owes a response its `Date`, `Server` and HSTS fields, through
//! [`Message::finalize_response`]; a client owes a request the authority it
//! was dialled with, through [`Message::finalize_request`].
//!
//! [`DateCache`] exists because writing an HTTP date is otherwise done once
//! per response: it keeps the date of the current second, written by
//! [`HTTPDate::write`], in thread-local storage and writes it again only when
//! the clock ticks.

use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hsts::HSTSPolicy;
use crate::codecs::compression::Compression;
use crate::codecs::date::HTTPDate;
use crate::helpers::text::Text;
use crate::types::{Message, Method, Role};

/// A handle on the per-thread HTTP date cache.
///
/// The cache itself is thread-local, so this holds nothing and costs nothing
/// to make or copy; it exists to give the cache a name a caller can pass
/// around. A date is written at most once per thread per second, however many
/// responses go out in that second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DateCache;

thread_local! {
    /// The last second written on this thread, and its written form.
    pub static CACHED_DATE: Cell<(u64, [u8; HTTPDate::LENGTH])> = const { Cell::new((0, [0; HTTPDate::LENGTH])) };
}

impl DateCache {
    /// [`HTTPDate::format`], for a caller that has a `DateCache` to hand.
    ///
    /// Use [`DateCache::now`] instead when stamping responses; this allocates
    /// each time.
    pub fn format(unix_seconds: u64) -> String {
        HTTPDate::format(unix_seconds)
    }

    /// A handle on this thread's cache.
    pub fn new() -> Self {
        Self
    }

    /// The current time as an HTTP date, written again only when the second has turned.
    ///
    /// A clock that fails to read falls back to the Unix epoch rather than failing.
    pub fn now(&self) -> Text {
        let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);

        CACHED_DATE.with(|cell| {
            let (cached, mut octets) = cell.get();

            if cached != seconds || octets[0] == 0 {
                HTTPDate::write(seconds, &mut octets);
                cell.set((seconds, octets));
            }

            Text::from_utf8_lossy(&octets)
        })
    }
}

/// The finalisation a server connection applies to a response on the way out.
///
/// The counterpart of [`RequestFinalizer`]: every version's connection holds
/// one and calls it the same way, so the stamping of transport facts and the
/// fields of [`Message::finalize_response`] happen once, here, rather than
/// once per protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseFinalizer {
    /// The HSTS policy to attach to responses, if any.
    pub hsts: Option<HSTSPolicy>,

    /// Whether a response the handler gave no `Server` field is given
    /// `Server: Soyokaze`. On by default.
    pub server: bool,
}

impl Default for ResponseFinalizer {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ResponseFinalizer {
    /// A finalizer attaching `hsts`, when there is a policy to attach, and
    /// `Server: Soyokaze` where the handler set no `Server`.
    pub fn new(hsts: Option<HSTSPolicy>) -> Self {
        Self { hsts, server: true }
    }

    /// This finalizer, adding `Server: Soyokaze` only when `server` is true.
    pub fn with_server(self, server: bool) -> Self {
        Self { server, ..self }
    }

    /// Finalises a response about to leave a server connection.
    ///
    /// Does nothing on a client, or to a request: only a server owes the
    /// response its `Date`, `Server` and HSTS fields, and only a response
    /// carries them.
    ///
    /// A status code outside 100 to 599 cannot be sent (RFC 9110 §15), and
    /// a client that received one would read it as a `5xx` anyway, so such a
    /// response goes out as `500 Internal Server Error` with what else it
    /// carries, rather than as nothing at all when the connection refuses
    /// to write it.
    pub fn finalize(&self, role: Role, secure: bool, message: &mut Message) {
        if role.is_server() && message.is_response() {
            if message.status_code.is_some_and(|code| !(100..600).contains(&code)) {
                message.status_code = Some(500);
            }
            message.security.secure = secure;
            message.finalize_response_with(&DateCache, self.hsts.as_ref(), self.server);
        }
    }
}

impl Message {
    /// Fills in the fields a server owes on a response.
    ///
    /// Adds `Date` and `Server` when the handler left them out, and
    /// `Strict-Transport-Security` when a policy is configured and the message
    /// went over a secure transport. Nothing the handler set is overwritten.
    ///
    /// Requests and informational (1xx) responses are left alone: a 1xx is
    /// followed by the real response, which carries the fields instead.
    pub fn finalize_response(&mut self, date: &DateCache, hsts: Option<&HSTSPolicy>) {
        self.finalize_response_with(date, hsts, true);
    }

    /// [`Message::finalize_response`], adding `Server` only when `server` is
    /// true: a server behind a proxy, or one that would rather not name its
    /// software, leaves it out ([`ResponseFinalizer::server`]). A `Server`
    /// the handler set is kept either way.
    pub fn finalize_response_with(&mut self, date: &DateCache, hsts: Option<&HSTSPolicy>, server: bool) {
        if !self.is_response() {
            return;
        }

        if self.status_code.unwrap_or(0) < 200 {
            return;
        }

        let headers = &mut self.headers;

        if !headers.contains("date") {
            headers.append_lowercase("date", date.now());
        }

        if server && !headers.contains("server") {
            headers.append_lowercase("server", "Soyokaze");
        }

        if let Some(policy) = hsts
            && self.security.secure
            && !headers.contains("strict-transport-security")
        {
            headers.append_lowercase("strict-transport-security", policy.value());
        }
    }

    /// Fills in the fields a client owes on a request.
    ///
    /// Adds `Host` when the caller left it out and there is an `authority` to
    /// add — a connection built over a transport the caller already had knows
    /// none. Nothing here is version specific: HTTP/1.x puts the authority in
    /// `Host` and sends it as it stands, and HTTP/2 and HTTP/3 frame the same
    /// field as `:authority`, which is what [`Fields::of`] does with it.
    ///
    /// Adds `Accept-Encoding` too, naming every coding this crate decodes, so
    /// that a response may come back compressed and be handed to the caller
    /// decoded. It is added whether or not an authority is known, since it
    /// concerns the response rather than where the request is going, and it is
    /// left off a `CONNECT`, which carries no content either way.
    ///
    /// Responses are left alone.
    ///
    /// [`Fields::of`]: crate::versions::common::Fields::of
    pub fn finalize_request(&mut self, authority: Option<&str>) {
        if !self.is_request() {
            return;
        }

        let tunneling = self.method == Some(Method::CONNECT);
        let headers = &mut self.headers;

        if let Some(authority) = authority
            && !headers.contains("host")
        {
            headers.append_lowercase("host", authority);
        }

        if !tunneling && !headers.contains("accept-encoding") {
            headers.append_lowercase("accept-encoding", Compression::ACCEPTED);
        }
    }
}

/// The finalisation a client connection applies to a request on the way out.
///
/// The counterpart of [`ResponseFinalizer`]: every version's connection holds
/// one and calls it the same way, so the fields of
/// [`Message::finalize_request`] are supplied once, here, rather than once per
/// protocol or — worse — once per caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestFinalizer {
    /// The authority the connection was dialled with, if it is known.
    ///
    /// A connection built over a transport the caller already had knows no
    /// authority, and leaves this unset rather than inventing one.
    pub authority: Option<Text>,
}

impl RequestFinalizer {
    /// A finalizer supplying `authority`, when there is one to supply.
    pub fn new(authority: Option<impl Into<Text>>) -> Self {
        Self { authority: authority.map(Into::into) }
    }

    /// Finalises a request about to leave a client connection.
    ///
    /// Does nothing on a server, or to a response: only a client owes the
    /// request the fields [`Message::finalize_request`] fills in, and only a
    /// request carries them. A connection that knows no authority still runs,
    /// because only the `Host` half of that depends on one.
    pub fn finalize(&self, role: Role, message: &mut Message) {
        if role.is_client() && message.is_request() {
            message.finalize_request(self.authority.as_deref());
        }
    }
}
