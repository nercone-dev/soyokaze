//! HTTP/1.0 and HTTP/1.1.
//!
//! One message at a time in each direction, framed as a start line, a field
//! section, and a body whose length comes from `Content-Length`,
//! `Transfer-Encoding`, or the connection closing — which is what
//! [`BodyLength::of`] works out.
//!
//! [`H1Connection`] tracks pipelined requests so that a response can be
//! matched to the method that asked for it, which some bodies need in order to
//! be framed at all: a response to `HEAD` has no body however it is labelled.
//!
//! The parsers here are strict on the things that let two intermediaries read
//! one byte stream as two different messages — bare LF, obsolete line folding,
//! `Content-Length` alongside `Transfer-Encoding`, `Content-Length` values that
//! disagree — since that is what request smuggling is built out of.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::body::{BodyFeed, BodySignal};

use crate::codecs::compression::{Compression, EncoderSettings};
use crate::helpers::scan::{self, Scan};
use crate::helpers::sync::{self, Lock, Pace};
use crate::helpers::text::Text;
use crate::tls::Security;
use crate::types::{Body, BodyReader, ConnectionID, HeaderCase, Headers, Limits, Message, Method, Piece, Role, Version};
use crate::versions::common::{self, Authority, Buffer, Error};
use crate::versions::connection::Connection;

/// The ceilings an [`H1Connection`] holds itself to.
///
/// RFC 9112 framing and nothing else. The start line and chunk ceilings are
/// HTTP/1.x's alone, and no HTTP/2 window or QPACK setting appears here — a
/// connection carries the numbers it uses, not the whole crate's.
///
/// [`Limits`] converts into one, so a caller configuring everything at once
/// still passes the one struct and each connection takes its own share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct H1Limits {
    /// In bytes, the total size of a message allowed for reception.
    pub max_message_size: u64,
    /// In bytes, the message body size allowed for reception.
    pub max_message_body_size: u64,
    /// In bytes, the size a received response body may reach once its content
    /// coding is undone.
    ///
    /// Only a user agent decodes what it receives. A proxy hands a response
    /// on as it came, and a server hands a request body over still coded: a
    /// handler that decodes it chooses its own ceiling.
    pub max_decompressed_body_size: u64,
    /// In bytes, the request/status line ceiling.
    pub max_start_line_size: u32,
    /// In bytes, the whole header (or trailer) block.
    pub max_headers_size: u64,
    /// The number of header fields allowed in one block.
    pub max_header_count: u16,
    /// In bytes, the chunk-size line ceiling for chunked transfer encoding.
    pub max_chunk_header_size: u32,
    /// In bytes, the body size up to which head and body go out as one write.
    pub inline_body_size: u64,
    /// The number of requests that may be pipelined at once.
    pub max_concurrent_streams: u32,
    /// In bytes, how much room each read from the transport is given.
    pub read_chunk_size: u64,
    /// In bytes, the largest piece a streamed body is read and sent in.
    pub stream_chunk_size: u64,
    /// In bytes, the buffer size above which an idle connection gives memory back.
    pub idle_capacity: u64,
    /// In seconds, how long one read may wait (0 waits forever).
    pub read_timeout: f64,
    /// In seconds, how long one write may wait (0 waits forever).
    pub write_timeout: f64,
    /// In seconds, how long one whole message may take to arrive (0 waits forever).
    pub receive_timeout: f64,
    /// In seconds, how long one whole message may take to send (0 waits forever).
    pub send_timeout: f64,
    /// Octets per second a body being received must keep up while its reader waits (0 sets no floor).
    pub min_body_rate: u64,
    /// In seconds, how long a body's reader may wait before [`H1Limits::min_body_rate`] applies.
    pub body_rate_grace: f64,
    /// How a body this connection codes is encoded; see [`Limits::encoder`].
    pub encoder: EncoderSettings,
    /// Whether a client connection adds `Accept-Encoding` and decodes what comes back; see [`Limits::content_codings`].
    pub content_codings: bool,
    /// In seconds, how long a closing server reads and discards what the client still sends; see [`Limits::h1_linger_timeout`].
    pub linger_timeout: f64,
}

impl Default for H1Limits {
    fn default() -> Self {
        Limits::default().into()
    }
}

impl From<Limits> for H1Limits {
    fn from(limits: Limits) -> Self {
        Self {
            max_message_size: limits.max_message_size,
            max_message_body_size: limits.max_message_body_size,
            max_decompressed_body_size: limits.max_decompressed_body_size,
            max_start_line_size: limits.max_start_line_size,
            max_headers_size: limits.max_headers_size,
            max_header_count: limits.max_header_count,
            max_chunk_header_size: limits.max_chunk_header_size,
            inline_body_size: limits.inline_body_size,
            max_concurrent_streams: limits.max_concurrent_streams,
            read_chunk_size: limits.read_chunk_size,
            stream_chunk_size: limits.stream_chunk_size,
            idle_capacity: limits.idle_capacity,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
            min_body_rate: limits.min_body_rate,
            body_rate_grace: limits.body_rate_grace,
            encoder: limits.encoder(),
            content_codings: limits.content_codings,
            linger_timeout: limits.h1_linger_timeout,
        }
    }
}

/// Finding the end of a CRLF-terminated line in a buffer.
///
/// This is HTTP/1.x parsing and lives with HTTP/1.x: a line terminator is not
/// vocabulary the binary versions share, and [`Buffer`] is a byte buffer that
/// knows nothing about lines. It is written against the buffer's public
/// surface, as any other caller would be.
pub struct Line;

impl Line {
    // A trailing CR might belong to the terminator. Once LF arrives the
    // complete line is checked without either octet of the CRLF.
    fn partial_len(data: &[u8]) -> usize {
        data.len() - usize::from(data.last() == Some(&b'\r'))
    }

    /// Reads until a CRLF-terminated line is buffered, and returns its length
    /// without the terminator.
    ///
    /// The line is left in the buffer, so the caller can parse it in place and
    /// then consume its length plus two.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a bare LF, which is what lets two
    /// intermediaries disagree about where a message ends; [`Error::Limit`]
    /// when the line runs past `max`; [`Error::Closed`] when the transport ends
    /// first; and otherwise as [`Buffer::fill`].
    pub async fn end<T>(buffer: &mut Buffer, transport: &mut T, max: usize, timeout: f64) -> Result<usize, Error>
    where
        T: AsyncRead + Unpin,
    {
        let mut searched = 0;

        loop {
            if let Some(offset) = Scan::find(&buffer.as_slice()[searched..], b'\n') {
                let end = searched + offset;
                if end == 0 || buffer.as_slice()[end - 1] != b'\r' {
                    return Err(Error::Protocol("line is not terminated by CRLF".into()));
                }

                if end - 1 > max {
                    return Err(Error::Limit(format!("line exceeds {max} octets")));
                }

                return Ok(end - 1);
            }

            searched = buffer.len();
            if Self::partial_len(buffer.as_slice()) > max {
                return Err(Error::Limit(format!("line exceeds {max} octets")));
            }

            if !buffer.fill(transport, timeout).await? {
                return Err(Error::Closed);
            }
        }
    }
}

/// Whether an HTTP/1.x connection survives a message.
pub struct Persistence;

impl Persistence {
    /// Whether `headers` list `option` in `Connection`, across repeated
    /// lines and comma-separated lists, ignoring case (RFC 9110 §7.6.1).
    pub fn lists(headers: &Headers, option: &str) -> bool {
        headers
            .get_all_bytes("connection")
            .flat_map(|value| value.split(|octet| *octet == b','))
            .any(|token| Scan::trim_whitespace(token).eq_ignore_ascii_case(option.as_bytes()))
    }

    /// Whether the connection survives this message.
    ///
    /// A `close` token in `Connection` ends it whatever the version says.
    /// Otherwise HTTP/1.0 needs an explicit `keep-alive` to stay up, and every
    /// later version stays up by default.
    pub fn keep_alive(headers: Option<&Headers>, version: Version) -> bool {
        let mut close = false;
        let mut keep = false;

        if let Some(headers) = headers {
            for value in headers.get_all_bytes("connection") {
                for token in value.split(|octet| *octet == b',') {
                    let token = Scan::trim_whitespace(token);

                    if token.eq_ignore_ascii_case(b"close") {
                        close = true;
                    } else if token.eq_ignore_ascii_case(b"keep-alive") {
                        keep = true;
                    }
                }
            }
        }

        if close {
            return false;
        }

        match version {
            Version::V1_0 => keep,
            Version::V1_1 | Version::V2_0 | Version::V3_0 => true,
        }
    }
}

/// The `Expect` field, which is what a client asks for before it commits to
/// sending content.
pub struct Expectation;

impl Expectation {
    /// The one expectation HTTP defines.
    pub const CONTINUE: &'static str = "100-continue";

    /// The interim status that answers it.
    pub const STATUS: u16 = 100;

    /// The final status that answers an expectation this end cannot meet.
    pub const FAILED: u16 = 417;

    /// Whether a request asks to be told to go ahead before it sends content.
    ///
    /// HTTP/1.0 has no interim responses to build on, so an `Expect` there is
    /// ignored rather than answered — RFC 9110 §10.1.1. The token is matched
    /// across repeats and comma-separated lists, as every field of this shape
    /// is.
    pub fn requested(headers: Option<&Headers>, version: Version) -> bool {
        if version == Version::V1_0 {
            return false;
        }

        headers.is_some_and(|headers| {
            headers
                .get_all_bytes("expect")
                .flat_map(|value| value.split(|octet| *octet == b','))
                .any(|token| Scan::trim_whitespace(token).eq_ignore_ascii_case(Self::CONTINUE.as_bytes()))
        })
    }

    /// Whether a request names an expectation other than
    /// [`Expectation::CONTINUE`], which is the only one this end can meet.
    ///
    /// RFC 9110 §10.1.1 lets a server answer such a request with
    /// [`Expectation::FAILED`]. HTTP/1.0 is left alone for the same reason
    /// [`Expectation::requested`] leaves it alone, and empty list elements are
    /// skipped, as RFC 9110 §5.6.1 asks of every list.
    pub fn unmet(headers: Option<&Headers>, version: Version) -> bool {
        if version == Version::V1_0 {
            return false;
        }

        headers.is_some_and(|headers| {
            // Read as held, so an expectation that is not UTF-8 is one this
            // end cannot meet rather than one it never saw.
            headers
                .get_all_bytes("expect")
                .flat_map(|value| value.split(|octet| *octet == b','))
                .map(Scan::trim_whitespace)
                .any(|token| !token.is_empty() && !token.eq_ignore_ascii_case(Self::CONTINUE.as_bytes()))
        })
    }
}

/// The start line: a request line or a status line.
///
/// [`StartLine::parse`] tells the two apart by the leading `HTTP/`, since that
/// is the only thing distinguishing them before any field is read.
pub struct StartLine;

impl StartLine {
    /// The status codes a status line may carry: [`crate::responses::Status::CODES`].
    pub const STATUS_CODES: std::ops::RangeInclusive<u16> = crate::responses::Status::CODES;

    /// Appends the start line, without its terminating CRLF.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for a message that is not HTTP/1.x, and
    /// [`Error::Protocol`] for one that is neither a request nor a response,
    /// whose status code is outside [`StartLine::STATUS_CODES`], whose
    /// target [`URL::is_target`] refuses — a target carrying a space
    /// or a CRLF would otherwise write a second request line, which is what
    /// request smuggling is built out of — or whose target is in none of
    /// the forms of RFC 9112 §3.2 or in one its method may not use
    /// ([`TargetForm::allows`]): a `CONNECT` to a path, say, or a `GET *`.
    ///
    /// [`URL::is_target`]: crate::types::URL::is_target
    pub fn write(message: &Message, out: &mut BytesMut) -> Result<(), Error> {
        if message.version.major() != 1 {
            return Err(Error::Version(format!("{} has no start line", message.version)));
        }

        let version = message.version.as_str();

        if let Some(method) = message.method {
            let target = message.target.as_deref().unwrap_or("/");

            if !crate::types::URL::is_target(target) {
                return Err(Error::Protocol(format!("request target {target:?} is malformed")));
            }

            match TargetForm::of(target) {
                Some(form) if form.allows(method) => {}
                Some(form) => return Err(Error::Protocol(format!("{method} cannot be sent with a target in {form:?} form"))),
                None => return Err(Error::Protocol(format!("request target {target:?} is in none of the forms RFC 9112 defines"))),
            }

            for part in [method.as_str().as_bytes(), b" ", target.as_bytes(), b" ", version.as_bytes()] {
                out.extend_from_slice(part);
            }

            return Ok(());
        }

        if let Some(status_code) = message.status_code {
            if !Self::STATUS_CODES.contains(&status_code) {
                return Err(Error::Protocol(format!("status code {status_code} is outside 100 to 599")));
            }

            let reason = crate::responses::Status::reason(status_code);
            let digits = [b'0' + (status_code / 100) as u8, b'0' + (status_code / 10 % 10) as u8, b'0' + (status_code % 10) as u8];
            for part in [version.as_bytes(), b" ", &digits, b" ", reason.as_bytes()] {
                out.extend_from_slice(part);
            }

            return Ok(());
        }

        Err(Error::Protocol("message is neither a request nor a response".into()))
    }

    /// [`StartLine::write`], returning the line on its own.
    ///
    /// # Errors
    ///
    /// As [`StartLine::write`].
    pub fn encode(message: &Message) -> Result<Vec<u8>, Error> {
        let mut out = BytesMut::new();
        Self::write(message, &mut out)?;
        Ok(out.into())
    }

    /// Parses a start line into an empty request or response.
    ///
    /// A line beginning `HTTP/` is read as a status line and anything else as a
    /// request line.
    ///
    /// # Errors
    ///
    /// As [`StartLine::parse_bytes`].
    #[inline]
    pub fn parse(line: &str) -> Result<Message, Error> {
        Self::parse_bytes(line.as_bytes())
    }

    /// [`StartLine::parse`] over raw octets.
    ///
    /// A status line is read an octet at a time, so a reason phrase carrying
    /// `obs-text` — which RFC 9112 admits and UTF-8 does not — parses. A
    /// request line still has to be UTF-8, since a target is held as text.
    /// A status line that ends right after its status code, without the SP
    /// RFC 9112 §4 has a server send before an empty reason phrase, is read
    /// as having an empty one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a malformed line — a missing field, a
    /// status code that is not three digits or is outside
    /// [`StartLine::STATUS_CODES`], a control octet other than a tab
    /// in the reason phrase, a method that is not a token or is longer than
    /// [`ExtensionMethod::CAPACITY`](crate::types::ExtensionMethod::CAPACITY),
    /// or a request target that
    /// is empty, is not UTF-8, or carries a space or a control octet — and
    /// [`Error::Version`] for a version that is not HTTP/1.x.
    pub fn parse_bytes(line: &[u8]) -> Result<Message, Error> {
        if line.starts_with(b"HTTP/") {
            let Some(first) = Scan::find(line, b' ') else {
                return Err(Error::Protocol("status line has no status code".into()));
            };

            let (version, rest) = Self::split(line, first);
            // RFC 9112 §4 has a server send the SP before an absent reason
            // phrase, but lets a recipient parse on word boundaries and
            // ignore trailing whitespace, and has a client ignore the phrase:
            // a line that ends right after the status code has an empty one.
            // The status code is still exactly three digits, so this reads no
            // line two ways — see `.docs/security/http1.md`.
            let (status_code, reason) = match Scan::find(rest, b' ') {
                Some(second) => Self::split(rest, second),
                None => (rest, &b""[..]),
            };

            if status_code.len() != 3 || !status_code.iter().all(u8::is_ascii_digit) {
                return Err(Error::Protocol(format!("status code {:?} is not three digits", String::from_utf8_lossy(status_code))));
            }

            if !Octets::is_reason_bytes(reason) {
                return Err(Error::Protocol("reason phrase contains a control character other than a tab".into()));
            }

            let status_code = u16::from(status_code[0] - b'0') * 100 + u16::from(status_code[1] - b'0') * 10 + u16::from(status_code[2] - b'0');

            if !Self::STATUS_CODES.contains(&status_code) {
                return Err(Error::Protocol(format!("status code {status_code} is outside 100 to 599")));
            }

            return Ok(Message::response(status_code, Self::version_bytes(version)?));
        }

        let Some(first) = Scan::find(line, b' ') else {
            return Err(Error::Protocol("request line has no target".into()));
        };

        let (method, rest) = Self::split(line, first);
        let (target, version) = match Scan::find(rest, b' ') {
            Some(second) => Self::split(rest, second),
            None => return Err(Error::Protocol("request line has no version".into())),
        };

        // RFC 9110 §9.1: any token is a method, read exactly as written.
        let method = Method::from_bytes(method).map_err(|error| match error {
            Error::Limit(_) => Error::Protocol(format!("method of {} octets is longer than any this end implements", method.len())),
            _ => Error::Protocol(format!("method {:?} is not a token", String::from_utf8_lossy(method))),
        })?;

        let target = match std::str::from_utf8(target) {
            Ok(text) if Octets::is_target(text) => text,
            _ => return Err(Error::Protocol(format!("request target {:?} is malformed", String::from_utf8_lossy(target)))),
        };

        Ok(Message::request(method, target, Self::version_bytes(version)?))
    }

    /// The status a server should answer a request line it could not parse
    /// with.
    ///
    /// 501 for a method longer than any this end implements (RFC 9112 §3:
    /// longer than [`ExtensionMethod::CAPACITY`]), 505 for a well-formed
    /// version that is not HTTP/1.x, and 400 for everything else, a method
    /// that is not a token included — so the client is told which part it got
    /// wrong rather than just that something was. A method that is a token
    /// is not refused here, whichever it is: whether it is implemented is the
    /// handler's to say.
    ///
    /// [`ExtensionMethod::CAPACITY`]: crate::types::ExtensionMethod::CAPACITY
    #[inline]
    pub fn error_status(line: &str) -> u16 {
        Self::error_status_bytes(line.as_bytes())
    }

    /// [`StartLine::error_status`] over raw octets.
    pub fn error_status_bytes(line: &[u8]) -> u16 {
        let Some(first) = Scan::find(line, b' ') else {
            return 400;
        };

        let (method, rest) = Self::split(line, first);
        let (target, version) = match Scan::find(rest, b' ') {
            Some(second) => Self::split(rest, second),
            None => return 400,
        };

        match Method::from_bytes(method) {
            Ok(_) => {}
            // RFC 9112 §3: "A server that receives a method longer than any
            // that it implements SHOULD respond with a 501".
            Err(Error::Limit(_)) => return 501,
            // A method that is not a token makes an invalid request-line,
            // which RFC 9112 §3 answers with 400.
            Err(_) => return 400,
        }

        if !matches!(std::str::from_utf8(target), Ok(target) if Octets::is_target(target)) {
            return 400;
        }

        // RFC 9110 §15.6.6: 505 is for a major version this end does not
        // support, so only a version that is one — `HTTP/<digit>.<digit>`
        // (RFC 9112 §2.3) — earns it. Anything else, a third space included
        // (`GET /a b HTTP/1.1`), is a request line that does not match the
        // grammar of RFC 9112 §3, and is answered with 400.
        if Self::version_bytes(version).is_err() && Self::is_version_syntax(version) {
            return 505;
        }

        400
    }

    /// Whether `octets` has the shape of an HTTP-version, `HTTP/` and a digit
    /// on each side of a dot (RFC 9112 §2.3), whichever version it names.
    pub fn is_version_syntax(octets: &[u8]) -> bool {
        matches!(octets, [b'H', b'T', b'T', b'P', b'/', major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit())
    }

    /// Reads an HTTP/1.x version from a start line.
    ///
    /// # Errors
    ///
    /// As [`StartLine::version_bytes`].
    #[inline]
    pub fn version(text: &str) -> Result<Version, Error> {
        Self::version_bytes(text.as_bytes())
    }

    /// [`StartLine::version`] over raw octets.
    ///
    /// Any `HTTP/1.x` (RFC 9112 §2.3: one digit on each side of the dot) is
    /// read: `HTTP/1.0` as HTTP/1.0, and `HTTP/1.1` or any higher minor
    /// version as HTTP/1.1. RFC 9110 §2.5 has a recipient process a message
    /// of a higher minor version than it implements as if it were the highest
    /// minor version it does implement, since minor versions are compatible
    /// by design; refusing one with 505 would lock out a future HTTP/1.2
    /// peer for no reason.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for anything that is not `HTTP/1.` and a
    /// digit — another major version, or a malformed one.
    pub fn version_bytes(text: &[u8]) -> Result<Version, Error> {
        match text {
            b"HTTP/1.0" => Ok(Version::V1_0),
            [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor] if minor.is_ascii_digit() => Ok(Version::V1_1),
            _ => Err(Error::Version(format!("{:?} is not an HTTP/1.x version", String::from_utf8_lossy(text)))),
        }
    }

    /// Splits a line at `at`, discarding the octet there.
    ///
    /// # Panics
    ///
    /// Panics when `at` is past the end.
    pub fn split(line: &[u8], at: usize) -> (&[u8], &[u8]) {
        (&line[..at], &line[at + 1..])
    }
}

/// What each octet is allowed to be part of.
///
/// [`Octets::TABLE`] is read a lane at a time by [`Scan::all_in_class`], so a
/// whole name is classified without branching per octet.
pub struct Octets;

impl Octets {
    /// [`Octets::TABLE`]: the octet may appear in a token, and so in a field
    /// name.
    pub const TOKEN: u8 = 1 << 0;
    /// [`Octets::TABLE`]: the octet may appear in a field value, and so in a
    /// reason phrase.
    ///
    /// `field-vchar = VCHAR / obs-text` with a space or a tab between, and
    /// `reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )`, are the same set of
    /// octets: everything but a control octet, a tab excepted.
    pub const FIELD: u8 = 1 << 1;
    /// [`Octets::TABLE`]: the octet may appear in a request target.
    ///
    /// A target is delimited by the spaces around it, so unlike a field value
    /// it admits neither a space nor a tab.
    pub const TARGET: u8 = 1 << 2;
    /// [`Octets::TABLE`]: the octet may appear in the path of an origin-form
    /// target, [`TargetForm::is_origin`].
    ///
    /// RFC 3986 §3.3's `pchar` and the `/` between segments, `%` included
    /// for the `pct-encoded` triplets [`TargetForm::is_origin`] checks on
    /// their own, and the `[`, `]`, `|` and `^` that browsers send as they
    /// are (the WHATWG URL Standard's path percent-encode set leaves them
    /// out), so that a request every browser sends is not refused.
    pub const PATH: u8 = 1 << 3;
    /// [`Octets::TABLE`]: the octet may appear in the query of an
    /// origin-form target, [`TargetForm::is_origin`].
    ///
    /// RFC 3986 §3.4's `query` — [`Octets::PATH`] and `?` — and the
    /// `` ` ``, `{`, `}` and `\` that browsers send in a query as they are
    /// (the WHATWG URL Standard's query percent-encode set leaves them out).
    pub const QUERY: u8 = 1 << 4;

    /// The or of [`Octets::TOKEN`], [`Octets::FIELD`], [`Octets::TARGET`],
    /// [`Octets::PATH`] and [`Octets::QUERY`] for each octet.
    pub const TABLE: &'static [u8; 256] = &{
        let mut octets = [0u8; 256];
        let mut value = 0usize;

        while value < 256 {
            let byte = value as u8;

            let token = byte.is_ascii_alphanumeric()
                || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');

            let field = byte == b'\t' || (byte >= 0x20 && byte != 0x7f);
            let target = byte > 0x20 && byte != 0x7f;

            // RFC 3986 §2.3 unreserved, §2.2 sub-delims, and the `:`, `@`
            // of `pchar`; then `/` and `%`; then what browsers leave as is.
            let path = byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~')
                || matches!(byte, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
                || matches!(byte, b':' | b'@' | b'/' | b'%')
                || matches!(byte, b'[' | b']' | b'|' | b'^');
            let query = path || matches!(byte, b'?' | b'`' | b'{' | b'}' | b'\\');

            octets[value] = (token as u8) | (field as u8) << 1 | (target as u8) << 2 | (path as u8) << 3 | (query as u8) << 4;
            value += 1;
        }

        octets
    };

    /// Whether an octet is a control character, tab included.
    pub fn is_control(byte: u8) -> bool {
        byte < 0x20 || byte == 0x7f
    }

    /// Whether a string is a non-empty token, and so usable as a field name.
    pub fn is_token(text: &str) -> bool {
        Self::is_token_bytes(text.as_bytes())
    }

    /// Whether a string is a non-empty request target.
    #[inline]
    pub fn is_target(text: &str) -> bool {
        Self::is_target_bytes(text.as_bytes())
    }

    /// Whether a string is usable as a reason phrase, carrying no control octet
    /// other than a tab.
    #[inline]
    pub fn is_reason(text: &str) -> bool {
        Self::is_reason_bytes(text.as_bytes())
    }

    /// [`Octets::is_token`] over raw octets.
    #[inline]
    pub fn is_token_bytes(text: &[u8]) -> bool {
        !text.is_empty() && Scan::all_in_class(text, Self::TABLE, Self::TOKEN)
    }

    /// [`Octets::is_target`] over raw octets.
    ///
    /// The class is a contiguous range, so it is answered by
    /// [`Scan::all_visible`] rather than by [`Octets::TABLE`] — the same
    /// answer the [`Octets::TARGET`] bit gives for one octet, without a lookup
    /// per octet, and the same one [`URL::is_target`] gives for decoded text.
    ///
    /// [`URL::is_target`]: crate::types::URL::is_target
    #[inline]
    pub fn is_target_bytes(text: &[u8]) -> bool {
        !text.is_empty() && Scan::all_visible(text)
    }

    /// [`Octets::is_reason`] over raw octets.
    #[inline]
    pub fn is_reason_bytes(text: &[u8]) -> bool {
        Scan::all_in_class(text, Self::TABLE, Self::FIELD)
    }

    /// How many octets of optional whitespace — spaces and tabs, RFC 9110
    /// §5.6.3 — `text` begins with.
    pub fn whitespace_length(text: &[u8]) -> usize {
        text.iter().position(|octet| !matches!(octet, b' ' | b'\t')).unwrap_or(text.len())
    }

    /// How many octets of a token `text` begins with, zero when it begins
    /// with none.
    pub fn token_length(text: &[u8]) -> usize {
        text.iter().position(|octet| Self::TABLE[*octet as usize] & Self::TOKEN == 0).unwrap_or(text.len())
    }

    /// How many octets of a `quoted-string` `text` begins with, both quotes
    /// included, or zero when it does not begin with a whole one.
    ///
    /// RFC 9110 §5.6.4: `qdtext` and the octet after a backslash are each a
    /// tab, a space, a visible character or `obs-text` — the octets
    /// [`Octets::FIELD`] admits — so neither a CR, an LF nor any other control
    /// octet can sit inside one.
    pub fn quoted_length(text: &[u8]) -> usize {
        if text.first() != Some(&b'"') {
            return 0;
        }

        let mut index = 1;
        while let Some(&octet) = text.get(index) {
            match octet {
                b'"' => return index + 1,
                b'\\' if text.get(index + 1).is_some_and(|&escaped| Self::TABLE[escaped as usize] & Self::FIELD != 0) => index += 2,
                b'\\' => return 0,
                _ if Self::TABLE[octet as usize] & Self::FIELD != 0 => index += 1,
                _ => return 0,
            }
        }

        0
    }
}

/// The four forms a request target takes — RFC 9112 §3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetForm {
    /// An absolute path and query, `/where?what`.
    Origin,
    /// A whole URI, `http://host/where`.
    Absolute,
    /// A host and a port, `host:443`, which only `CONNECT` uses.
    Authority,
    /// A lone `*`, which only `OPTIONS` uses.
    Asterisk,
}

impl TargetForm {
    /// Which form `target` is written in, or `None` when it is none of them.
    ///
    /// An absolute-form target is told apart from an authority-form one by
    /// the `://` after its scheme: `host:443` is a valid scheme followed by a
    /// colon, and only the method could otherwise say which was meant.
    pub fn of(target: &str) -> Option<Self> {
        if target == "*" {
            return Some(Self::Asterisk);
        }

        if target.starts_with('/') {
            return Some(Self::Origin);
        }

        if Self::authority(target).is_some() {
            return Some(Self::Absolute);
        }

        match Authority::split(target) {
            Some((_, Some(port))) if !port.is_empty() => Some(Self::Authority),
            _ => None,
        }
    }

    /// The authority an absolute-form target names, or `None` when `target`
    /// is not one or names none [`Authority::split`] accepts.
    ///
    /// A target carrying userinfo is refused here: RFC 9110 §4.2.4 deprecates
    /// it and asks a recipient to treat it as an error, since it is how a
    /// link names one host while appearing to name another.
    pub fn authority(target: &str) -> Option<&str> {
        let (scheme, rest) = target.split_once("://")?;

        let mut octets = scheme.bytes();
        let first = octets.next().is_some_and(|octet| octet.is_ascii_alphabetic());
        if !first || !octets.all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'-' | b'.')) {
            return None;
        }

        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];

        Authority::split(authority)?;
        Some(authority)
    }

    /// Whether `target` is a well-formed origin-form target, RFC 9112
    /// §3.2.1: `absolute-path [ "?" query ]`.
    ///
    /// The path is RFC 3986 §3.3 segments, each `%` the start of a
    /// `pct-encoded` triplet; the query is RFC 3986 §3.4's. Neither carries
    /// a `#`: a fragment is never sent (RFC 9110 §4.2.5), and one in a
    /// target is read as part of the path by some recipients and cut off by
    /// others. Each also admits the few octets browsers send as they are
    /// ([`Octets::PATH`], [`Octets::QUERY`]), and a query's `%` is not
    /// checked, since a browser sends a stray one as typed and the query is
    /// the application's to decode; a path is what a server routes on.
    pub fn is_origin(target: &str) -> bool {
        target.starts_with('/') && Self::is_path_query(target)
    }

    /// Whether `text` is a well-formed `path-abempty [ "?" query ]`, what
    /// follows the authority of an absolute-form target (RFC 3986 §3,
    /// RFC 9110 §4.2.1): the grammar and the exceptions of
    /// [`TargetForm::is_origin`], with a path that may also be empty.
    pub fn is_path_query(text: &str) -> bool {
        let (path, query) = match text.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (text, None),
        };

        let path = path.as_bytes();
        let escaped = path
            .iter()
            .enumerate()
            .filter(|(_, octet)| **octet == b'%')
            .all(|(at, _)| path.get(at + 1..at + 3).is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit)));

        path.first().is_none_or(|first| *first == b'/')
            && escaped
            && Scan::all_in_class(path, Octets::TABLE, Octets::PATH)
            && query.is_none_or(|query| Scan::all_in_class(query.as_bytes(), Octets::TABLE, Octets::QUERY))
    }

    /// Whether a request with `method` may carry a target in this form.
    ///
    /// RFC 9112 §3.2.3 and §3.2.4: the authority form is only for `CONNECT`
    /// and the asterisk form only for `OPTIONS`; and RFC 9110 §9.3.6:
    /// `CONNECT` takes nothing but the authority form. Any other method, an
    /// extension method included, takes the origin and absolute forms.
    pub fn allows(self, method: Method) -> bool {
        match self {
            Self::Origin | Self::Absolute => method != Method::CONNECT,
            Self::Authority => method == Method::CONNECT,
            Self::Asterisk => method == Method::OPTIONS,
        }
    }
}

/// Where a received request is going: its target and its `Host` field, held
/// to each other.
///
/// Two readers that settled on different hosts for one request are how a
/// request reaches something it was never routed to, so a server settles the
/// host once, as RFC 9112 §3.2 says, before anything else reads the request.
pub struct Routing;

impl Routing {
    /// Checks a received request's target and `Host`, and settles the host it
    /// is for.
    ///
    /// RFC 9112 §3.2: an HTTP/1.1 request carries exactly one `Host`, any
    /// request carries at most one, and its value is empty or an authority.
    /// The target must be in a form its method allows, with a well-formed
    /// path and query in the origin and absolute forms
    /// ([`TargetForm::is_origin`], [`TargetForm::is_path_query`]); and when it
    /// is in the absolute form its authority replaces whatever `Host` said
    /// (RFC 9112 §3.2.2), so the rest of the server reads one host whichever
    /// it looks at.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for each of those broken, which a server
    /// answers with 400.
    pub fn settle(message: &mut Message) -> Result<(), Error> {
        let (Some(method), Some(target)) = (message.method, message.target.as_deref()) else {
            return Err(Error::Protocol("a message without a method and a target is not a request".into()));
        };

        let Some(form) = TargetForm::of(target) else {
            return Err(Error::Protocol(format!("request target {target:?} is in none of the forms RFC 9112 defines")));
        };

        if !form.allows(method) {
            return Err(Error::Protocol(format!("{method} cannot be sent with a target in {form:?} form")));
        }

        // RFC 9112 §3: an invalid request-target is answered with 400.
        if form == TargetForm::Origin && !TargetForm::is_origin(target) {
            return Err(Error::Protocol(format!("request target {target:?} is not an origin-form path and query")));
        }

        if form == TargetForm::Authority && !Authority::is_tunnel_target(target) {
            return Err(Error::Protocol(format!("CONNECT target {target:?} names no usable port")));
        }

        let authority = match form {
            TargetForm::Absolute => TargetForm::authority(target),
            _ => None,
        };

        // An absolute-form target names the same path and query an
        // origin-form one does, and is held to the same grammar.
        if let Some(authority) = authority
            && !target.split_once("://").is_some_and(|(_, rest)| TargetForm::is_path_query(&rest[authority.len()..]))
        {
            return Err(Error::Protocol(format!("request target {target:?} does not carry a well-formed path and query")));
        }

        let headers = &mut message.headers;

        {
            // Counted and read as held, so a `Host` that is not UTF-8 is one
            // that is not an authority rather than one that is not there.
            let mut hosts = headers.get_all_bytes("host");

            match (hosts.next(), hosts.next()) {
                (Some(_), Some(_)) => return Err(Error::Protocol("request carries more than one Host".into())),
                (None, _) if message.version != Version::V1_0 => return Err(Error::Protocol("an HTTP/1.1 request carries no Host".into())),
                (Some(host), None) if !host.is_empty() && !std::str::from_utf8(host).is_ok_and(|host| Authority::split(host).is_some()) => {
                    return Err(Error::Protocol(format!("Host \"{}\" is not an authority", host.escape_ascii())));
                }
                _ => {}
            }
        }

        if let Some(authority) = authority {
            headers.set("host", authority);
        }

        Ok(())
    }

    /// Gives a request about to be sent the `Host` RFC 9112 §3.2 asks of
    /// it: the sending counterpart of [`Routing::settle`].
    ///
    /// A target in the absolute form names its own authority, and `Host`
    /// MUST be identical to it, so it replaces whatever `Host` the request
    /// carried; a `CONNECT`'s authority-form target is the authority in the
    /// same way (RFC 9110 §9.3.6). Otherwise the `Host` already on the
    /// request — the caller's, or the one the connection's
    /// [`RequestFinalizer`] added from the authority it dialled — stands.
    ///
    /// An `http` or `https` target always has an authority (RFC 9110 §4.2),
    /// so the empty `Host` RFC 9112 §3.2 keeps for a target without one is
    /// never the right answer here: an HTTP/1.1 request left with no `Host`
    /// is refused rather than sent with a guess.
    ///
    /// [`RequestFinalizer`]: crate::finalizer::RequestFinalizer
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for an HTTP/1.1 request that carries no
    /// `Host` and whose target names no authority, and for one that carries
    /// more than one `Host` (RFC 9112 §3.2 has a server refuse that with
    /// 400).
    pub fn address(message: &mut Message) -> Result<(), Error> {
        let (Some(method), Some(target)) = (message.method, message.target.as_deref()) else {
            return Ok(());
        };

        // RFC 9112 §3.2.2: with an absolute-form target, Host is the target's
        // authority. A target that looks absolute but names no authority
        // [`TargetForm::authority`] accepts — an empty one, or one with
        // userinfo, which RFC 9110 §4.2.4 forbids a sender to generate — is
        // refused here rather than sent beside a Host that differs from it.
        let authority = match TargetForm::of(target) {
            Some(TargetForm::Absolute) => TargetForm::authority(target),
            Some(TargetForm::Authority) if method == Method::CONNECT => Some(target),
            None if target.contains("://") => {
                return Err(Error::Invalid(format!("the absolute-form target {target:?} has no authority a Host can be taken from")));
            }
            _ => None,
        };

        if let Some(authority) = authority {
            message.headers.set("host", authority);
        }

        let mut hosts = message.headers.get_all_bytes("host");
        match (hosts.next(), hosts.next()) {
            (Some(_), Some(_)) => Err(Error::Invalid("a request cannot carry more than one Host".into())),
            (None, _) if message.version != Version::V1_0 => {
                Err(Error::Invalid("an HTTP/1.1 request needs a Host, and neither its target nor the connection names an authority".into()))
            }
            _ => Ok(()),
        }
    }
}

/// The two numeric formats HTTP/1 writes on the wire.
///
/// Decimal carries `Content-Length` and the status code; hexadecimal carries
/// chunk sizes. Both are written back-to-front into a fixed array so the caller
/// learns the length before committing to a buffer.
pub struct Number;

impl Number {
    /// Writes `value` as decimal into the back of `digits`, and returns where
    /// it starts.
    pub fn decimal(mut value: u64, digits: &mut [u8; 20]) -> usize {
        let mut index = digits.len();

        loop {
            index -= 1;
            digits[index] = b'0' + (value % 10) as u8;
            value /= 10;

            if value == 0 {
                return index;
            }
        }
    }

    /// Appends `value` as decimal.
    pub fn write_decimal(value: u64, out: &mut BytesMut) {
        let mut digits = [0u8; 20];
        let index = Self::decimal(value, &mut digits);
        out.extend_from_slice(&digits[index..]);
    }

    /// Writes `value` as lowercase hexadecimal into the back of `digits`, and
    /// returns where it starts.
    pub fn hexadecimal(mut value: u64, digits: &mut [u8; 16]) -> usize {
        let mut index = digits.len();

        loop {
            index -= 1;
            digits[index] = b"0123456789abcdef"[(value & 0xf) as usize];
            value >>= 4;

            if value == 0 {
                return index;
            }
        }
    }

    /// Appends `value` as lowercase hexadecimal.
    pub fn write_hexadecimal(value: u64, out: &mut BytesMut) {
        let mut digits = [0u8; 16];
        let index = Self::hexadecimal(value, &mut digits);
        out.extend_from_slice(&digits[index..]);
    }
}

/// Where the name and value sit within a field line, found without copying.
pub struct FieldSpans {
    /// The field name.
    pub name: Range<usize>,
    /// The field value, with surrounding whitespace already trimmed off.
    pub value: Range<usize>,
}

/// One field line, and the section they are gathered into.
///
/// The parsers reject what lets two intermediaries read one section two ways:
/// a name that is not a token, a value carrying a control octet, a line not
/// terminated by CRLF, and obsolete line folding.
pub struct Field;

impl Field {
    /// Appends one field line, terminator included, in the given casing.
    ///
    /// The value is written exactly as given, `obs-text` included (RFC 9110
    /// §5.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the name is not a token or the value
    /// carries a control octet — either of which would let the field break out
    /// of its line and inject another — and when the value starts or ends
    /// with whitespace, which is no part of a value (RFC 9110 §5.5) and which
    /// HTTP/2 and HTTP/3 refuse too.
    pub fn write(name: &str, value: impl AsRef<[u8]>, case: HeaderCase, out: &mut BytesMut) -> Result<(), Error> {
        let value = value.as_ref();

        if !Octets::is_token(name) {
            return Err(Error::Protocol(format!("field name {name:?} is not a token")));
        }

        if !Scan::is_field_value(value) {
            return Err(Error::Protocol(format!("field value of {name:?} contains a control character")));
        }

        if Scan::trim_whitespace(value).len() != value.len() {
            return Err(Error::Protocol(format!("field value of {name:?} starts or ends with whitespace")));
        }

        let start = out.len();
        out.extend_from_slice(name.as_bytes());
        case.apply_in_place(&mut out[start..]);
        for part in [b": ", value, b"\r\n"] {
            out.extend_from_slice(part);
        }

        Ok(())
    }

    /// [`Field::write`], returning the line on its own.
    ///
    /// # Errors
    ///
    /// As [`Field::write`].
    pub fn encode(name: &str, value: impl AsRef<[u8]>, case: HeaderCase) -> Result<Vec<u8>, Error> {
        let mut out = BytesMut::new();
        Self::write(name, value, case, &mut out)?;
        Ok(out.into())
    }

    /// Appends a whole field section, without the blank line that ends it.
    ///
    /// # Errors
    ///
    /// As [`Field::write`]. The buffer may hold a partial section when this
    /// fails.
    pub fn write_all(headers: &Headers, case: HeaderCase, out: &mut BytesMut) -> Result<(), Error> {
        out.reserve(Self::size(headers) as usize);

        for field in headers.fields() {
            Self::write(&field.name, &field.value, case, out)?;
        }
        Ok(())
    }

    /// [`Field::write_all`], returning the section on its own.
    ///
    /// # Errors
    ///
    /// As [`Field::write`].
    pub fn encode_all(headers: &Headers, case: HeaderCase) -> Result<Vec<u8>, Error> {
        let mut out = BytesMut::new();
        Self::write_all(headers, case, &mut out)?;
        Ok(out.into())
    }

    /// Appends a `Content-Length` field line, terminator included.
    ///
    /// Kept apart from [`Field::write`] because it goes out on nearly every
    /// message and neither the name nor the value can fail validation.
    pub fn write_content_length(length: u64, case: HeaderCase, out: &mut BytesMut) {
        let mut digits = [0u8; 20];
        let index = Number::decimal(length, &mut digits);

        let name = match case {
            HeaderCase::Title => "Content-Length",
            HeaderCase::Lower => "content-length",
        };

        for part in [name.as_bytes(), b": ", &digits[index..], b"\r\n"] {
            out.extend_from_slice(part);
        }
    }

    /// How many octets a field section will take on the wire, terminators
    /// included.
    pub fn size(headers: &Headers) -> u64 {
        headers.fields().iter().map(|field| (field.name.len() + field.value.len() + 4) as u64).sum()
    }

    /// The offset of the colon that ends a field name.
    ///
    /// The colon is found first and the name checked afterwards, since both go
    /// [`scan::LANES`] octets at a time that way, where walking the line once
    /// looking for either would have to stop on every octet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the name is empty, carries a non-token
    /// octet, or the line has no colon at all.
    #[inline]
    pub fn name_end(line: &[u8]) -> Result<usize, Error> {
        let Some(at) = Scan::find(line, b':') else {
            return Err(Error::Protocol(format!("field line {:?} has no colon", String::from_utf8_lossy(line))));
        };

        if at == 0 {
            return Err(Error::Protocol("field line has an empty name".into()));
        }

        if !Scan::all_in_class(&line[..at], Octets::TABLE, Octets::TOKEN) {
            return Err(Error::Protocol(format!("field name {:?} is not a token", String::from_utf8_lossy(&line[..at]))));
        }

        Ok(at)
    }

    /// Locates the name and value within a field line, and classifies the
    /// value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] as [`Field::name_end`] does, and when the
    /// value carries a control octet.
    #[inline]
    pub fn spans(line: &[u8]) -> Result<FieldSpans, Error> {
        let colon = Self::name_end(line)?;

        let rest = &line[colon + 1..];
        let start = rest.iter().position(|byte| !matches!(byte, b' ' | b'\t')).unwrap_or(rest.len());
        let end = rest.iter().rposition(|byte| !matches!(byte, b' ' | b'\t')).map_or(start, |index| index + 1);

        if Scan::classify_field_value(&rest[start..end]) & scan::VALUE_CONTROL != 0 {
            return Err(Error::Protocol(format!("field value of {:?} contains a control character", String::from_utf8_lossy(&line[..colon]))));
        }

        let value = colon + 1;
        Ok(FieldSpans { name: 0..colon, value: value + start..value + end })
    }

    /// Parses one field line into an owned lowercased name and value.
    ///
    /// # Errors
    ///
    /// As [`Field::spans`].
    pub fn parse(line: &str) -> Result<(String, String), Error> {
        let spans = Self::spans(line.as_bytes())?;

        let name = line.get(spans.name).unwrap_or_default().to_ascii_lowercase();
        let value = line.get(spans.value).unwrap_or_default().to_owned();

        Ok((name, value))
    }

    /// [`Field::parse`] over raw octets: the name into [`Text`], lowercased,
    /// and the value into [`crate::helpers::octets::Octets`] exactly as it
    /// arrived.
    ///
    /// The name has been held to `token`, so it is ASCII. The value is not
    /// decoded at all: RFC 9110 §5.5 allows `obs-text` in it and has a
    /// recipient treat that as opaque, and decoding it would make two values
    /// that differ on the wire the same one here.
    ///
    /// # Errors
    ///
    /// As [`Field::spans`].
    pub fn parse_bytes(line: &[u8]) -> Result<(Text, crate::helpers::octets::Octets), Error> {
        let spans = Self::spans(line)?;

        Ok((Text::from_ascii_lowercase(&line[spans.name]), crate::helpers::octets::Octets::from_slice(&line[spans.value])))
    }

    /// Parses a whole field section, without its terminating blank line.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past `max_count` fields, [`Error::Protocol`]
    /// for a line not terminated by CRLF or folded onto a continuation line,
    /// and otherwise as [`Field::spans`].
    pub fn parse_block(block: &[u8], max_count: usize) -> Result<Headers, Error> {
        let mut headers = Headers::with_capacity((block.len() / 32).min(max_count) + 1);
        let mut rest = block;

        while !rest.is_empty() {
            let Some(end) = Scan::find(rest, b'\n') else {
                return Err(Error::Protocol("line is not terminated by CRLF".into()));
            };

            if end == 0 || rest[end - 1] != b'\r' {
                return Err(Error::Protocol("line is not terminated by CRLF".into()));
            }

            let line = &rest[..end - 1];
            rest = &rest[end + 1..];

            if headers.len() >= max_count {
                return Err(Error::Limit(format!("more than {max_count} header fields")));
            }

            if matches!(line.first(), Some(b' ' | b'\t')) {
                return Err(Error::Protocol("field line is folded onto a continuation line".into()));
            }

            let (name, value) = Self::parse_bytes(line)?;
            headers.append_lowercase(name, value);
        }

        Ok(headers)
    }

    /// Finds the blank line that ends a field section.
    ///
    /// Returns where the field lines stop and where the section as a whole
    /// ends, the terminator included. `searched` carries how far the scan
    /// already got, so that repeated calls as more octets arrive do not rescan
    /// from the front.
    pub fn block_end(data: &[u8], searched: &mut usize) -> Option<(usize, usize)> {
        if data.len() >= 2 && data[0] == b'\r' && data[1] == b'\n' {
            return Some((0, 2));
        }

        let mut at = if *searched <= data.len() { *searched } else { 0 };

        while let Some(offset) = Scan::find(&data[at..], b'\n') {
            let line_end = at + offset;

            if data.len() < line_end + 3 {
                *searched = line_end;
                return None;
            }

            if data[line_end + 1] == b'\r' && data[line_end + 2] == b'\n' {
                return Some((line_end + 1, line_end + 3));
            }

            at = line_end + 1;
        }

        *searched = data.len();
        None
    }
}

/// Look ahead without consuming any bytes. A completed size line tells us
/// where the next one starts, even when its chunk has yet to arrive.
#[derive(Default)]
struct ChunkScan {
    at: usize,
    searched: usize,
    trailers: bool,
}

impl ChunkScan {
    // None means the lookahead cannot continue. The actual parser will
    // report the error, including any size limit that was crossed first.
    fn complete(&mut self, data: &[u8]) -> Option<bool> {
        while let Some(rest) = data.get(self.at..) {
            if self.trailers {
                return Some(Field::block_end(rest, &mut self.searched).is_some());
            }
            let Some(offset) = Scan::find(&rest[self.searched..], b'\n') else {
                self.searched = rest.len();
                break;
            };
            let end = self.searched + offset;
            let line = rest[..end].strip_suffix(b"\r")?;
            let size = Chunk::parse_line(line).ok()?;
            self.searched = 0;
            self.at += end + 1;
            if size == 0 {
                self.trailers = true;
            } else {
                self.at = self.at.checked_add(size)?.checked_add(2)?;
            }
        }
        Some(false)
    }
}

/// The chunked transfer coding: a size line, the data, and a CRLF, repeated
/// until a zero-length chunk ends the body.
pub struct Chunk;

impl Chunk {
    /// Whether `octets` hold a whole chunked body: every chunk, the last
    /// chunk, and the trailer section after it.
    ///
    /// Only asked, never consumed, so a body that arrived in full along with
    /// its head can be read at once rather than a piece at a time. Anything
    /// that does not parse is left for the reader to refuse.
    pub fn buffered_whole(octets: &[u8]) -> bool {
        ChunkScan::default().complete(octets).unwrap_or(false)
    }

    /// Appends one chunk: its size line, the data, and a CRLF.
    ///
    /// A zero-length chunk written this way would end the body, so callers
    /// filter empty data out rather than framing it.
    pub fn write(data: &[u8], out: &mut BytesMut) {
        out.reserve(data.len() + 20);
        Self::write_size(data.len() as u64, out);
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }

    /// Appends the size line of a chunk of `size` octets, CRLF included.
    ///
    /// What [`Chunk::write`] puts before the data, for a caller that hands the
    /// data to the transport on its own rather than copying it in.
    pub fn write_size(size: u64, out: &mut BytesMut) {
        Number::write_hexadecimal(size, out);
        out.extend_from_slice(b"\r\n");
    }

    /// Whether `text` is a run of chunk extensions, and nothing else.
    ///
    /// RFC 9112 §7.1.1:
    /// `chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`,
    /// a name being a token and a value a token or a quoted string. Read to
    /// the grammar rather than skipped up to the CRLF, since what a lax reader
    /// skips — a bare CR, a control octet — is what a stricter one splits a
    /// line on, and that is one stream read as two messages.
    pub fn is_extension(text: &[u8]) -> bool {
        let mut rest = text;

        while !rest.is_empty() {
            rest = &rest[Octets::whitespace_length(rest)..];
            let Some(after) = rest.strip_prefix(b";") else {
                return false;
            };

            rest = &after[Octets::whitespace_length(after)..];
            let name = Octets::token_length(rest);
            if name == 0 {
                return false;
            }
            rest = &rest[name..];

            let spaced = &rest[Octets::whitespace_length(rest)..];
            if let Some(after) = spaced.strip_prefix(b"=") {
                let value = &after[Octets::whitespace_length(after)..];
                let length = match value.first() {
                    Some(b'"') => Octets::quoted_length(value),
                    _ => Octets::token_length(value),
                };

                if length == 0 {
                    return false;
                }
                rest = &value[length..];
            }
        }

        true
    }

    /// [`Chunk::write`], returning the chunk on its own.
    pub fn encode(data: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::new();
        Self::write(data, &mut out);
        out.into()
    }

    /// Reads a chunk size, which is `1*HEXDIG` and nothing else.
    ///
    /// Kept apart from the standard library's radix parsing, which admits a
    /// leading `+`: a size a peer writes as `+5` would be read as five here
    /// and refused by the next hop, or the other way round, which is one byte
    /// stream read as two messages. Nothing is trimmed for the same reason.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the digits are empty, carry anything
    /// but hexadecimal, or name a size too large to address.
    pub fn size(digits: &[u8]) -> Result<usize, Error> {
        let malformed = || Error::Protocol(format!("chunk size {:?} is not hexadecimal", String::from_utf8_lossy(digits)));

        if digits.is_empty() {
            return Err(malformed());
        }

        let mut size = 0usize;
        for digit in digits {
            let value = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                b'A'..=b'F' => digit - b'A' + 10,
                _ => return Err(malformed()),
            };

            size = size
                .checked_mul(16)
                .and_then(|size| size.checked_add(value as usize))
                .ok_or_else(|| Error::Protocol("chunk size is too large to address".into()))?;
        }

        Ok(size)
    }

    /// Reads a chunk size line, returning where the data starts and how long it
    /// is.
    ///
    /// `None` when the line has not fully arrived yet. Chunk extensions are
    /// checked against [`Chunk::is_extension`] and then discarded, as RFC 9112
    /// §7.1.1 lets a recipient that understands none of them do.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the line is not terminated by CRLF or
    /// what follows the size is not a run of chunk extensions, and otherwise
    /// as [`Chunk::size`].
    pub fn parse_size(data: &[u8]) -> Result<Option<(usize, usize)>, Error> {
        let Some(end) = Scan::find(data, b'\n') else {
            return Ok(None);
        };

        if end == 0 || data[end - 1] != b'\r' {
            return Err(Error::Protocol("chunk size line is not terminated by CRLF".into()));
        }

        Ok(Some((end + 1, Self::parse_line(&data[..end - 1])?)))
    }

    fn parse_line(line: &[u8]) -> Result<usize, Error> {
        let digits = line.iter().position(|octet| !octet.is_ascii_hexdigit()).unwrap_or(line.len());
        let size = Self::size(&line[..digits])?;

        if !Self::is_extension(&line[digits..]) {
            return Err(Error::Protocol("chunk extension is malformed".into()));
        }

        Ok(size)
    }

    /// Reads one whole chunk.
    ///
    /// Returns how many octets the chunk occupies and where its data sits
    /// within them. A consumed count of zero means the chunk has not fully
    /// arrived yet; an empty range with a non-zero count is the final chunk
    /// that ends the body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] as [`Chunk::parse_size`] does, when the data
    /// is not terminated by CRLF, and when the size is too large to address.
    pub fn decode(data: &[u8]) -> Result<(usize, Range<usize>), Error> {
        let Some((start, size)) = Self::parse_size(data)? else {
            return Ok((0, 0..0));
        };

        if size == 0 {
            return Ok((start, 0..0));
        }

        let overflow = || Error::Protocol("chunk size is too large to address".into());
        let end = start.checked_add(size).ok_or_else(overflow)?;
        let terminator = end.checked_add(2).ok_or_else(overflow)?;

        if data.len() < terminator {
            return Ok((0, 0..0));
        }

        if &data[end..terminator] != b"\r\n" {
            return Err(Error::Protocol("chunk data is not terminated by CRLF".into()));
        }

        Ok((terminator, start..end))
    }
}

/// How the length of a message body is determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLength {
    /// There is no body.
    None,
    /// The body is chunked, and ends at a zero-length chunk.
    Chunked,
    /// The body is exactly this many octets.
    Fixed(u64),
    /// The body ends when the connection closes.
    Close,
}

impl BodyLength {
    /// The one transfer coding that frames a body rather than coding it.
    pub const CHUNKED: &'static str = "chunked";

    /// Works out how a message's body is framed.
    ///
    /// `method` is the method of the request this responds to, which some
    /// responses need in order to be framed at all: a response to `HEAD` has no
    /// body however it is labelled, and a successful response to `CONNECT` is
    /// followed by tunnelled octets rather than a body. Pass `None` for a
    /// request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `Transfer-Encoding` and
    /// `Content-Length` are both present, when an HTTP/1.0 message carries
    /// `Transfer-Encoding` at all, when a request's `Transfer-Encoding` does
    /// not end in `chunked`, and when two `Content-Length` values disagree.
    /// Each of these is a way of making one byte stream read as two different
    /// messages. Otherwise as [`common::Fields::content_length`].
    pub fn of(message: &Message, method: Option<Method>) -> Result<Self, Error> {
        if message.is_response() && (message.is_bodyless(method) || message.opens_tunnel(method)) {
            return Ok(Self::None);
        }

        let headers = &message.headers;

        let encoded = headers.contains("transfer-encoding");

        // RFC 9112 §6.1: Transfer-Encoding arrived in HTTP/1.1, so an HTTP/1.0
        // message carrying it has most likely passed through something that
        // did not remove the coding it named, and its framing — whatever a
        // Content-Length beside it says — cannot be trusted.
        if encoded && message.version == Version::V1_0 {
            return Err(Error::Protocol("an HTTP/1.0 message carries Transfer-Encoding".into()));
        }

        let declared = common::Fields::content_length(headers)?;

        if encoded && declared.is_some() {
            return Err(Error::Protocol("Transfer-Encoding and Content-Length are both present".into()));
        }

        if encoded {
            let applied = Self::codings(headers).filter(|coding| coding.eq_ignore_ascii_case(Self::CHUNKED.as_bytes())).count();

            if applied > 1 {
                return Err(Error::Protocol("the chunked transfer coding is applied more than once".into()));
            }

            let last = Self::codings(headers).last().unwrap_or_default();

            if !last.eq_ignore_ascii_case(Self::CHUNKED.as_bytes()) {
                // A coding applied before chunked would leave the body framed
                // by something this end cannot read, which on a request is a
                // length it must not guess at.
                return if message.is_request() || applied > 0 {
                    Err(Error::Protocol("Transfer-Encoding does not end with chunked".into()))
                } else {
                    Ok(Self::Close)
                };
            }

            return Ok(Self::Chunked);
        }

        if let Some(length) = declared {
            return Ok(Self::Fixed(length));
        }

        if message.is_request() { Ok(Self::None) } else { Ok(Self::Close) }
    }

    /// The transfer codings a field section names, in the order they were
    /// applied.
    ///
    /// Every `Transfer-Encoding` line is read as one list, each member
    /// trimmed, and empty members skipped — RFC 9110 §5.6.1. The members are
    /// the octets as they arrived: a line that is not UTF-8 still names
    /// codings, which this end does not understand, and passing over it
    /// would read a body framed by a coding nobody looked at.
    pub fn codings(headers: &Headers) -> impl Iterator<Item = &[u8]> {
        headers
            .get_all_bytes("transfer-encoding")
            .flat_map(|value| value.split(|octet| *octet == b','))
            .map(Scan::trim_whitespace)
            .filter(|coding| !coding.is_empty())
    }

    /// Whether every transfer coding a field section names is one this end
    /// can remove, which is exactly one `chunked` and nothing else.
    ///
    /// [`BodyLength::of`] only needs the last coding to be `chunked` to find
    /// where a body ends; this is the stricter question of whether the body
    /// inside can be read. A body `gzip, chunked` would otherwise be handed on
    /// still gzipped with nothing saying so. RFC 9112 §6.1 has a server answer
    /// a coding it does not understand with 501.
    pub fn understood(headers: &Headers) -> bool {
        let mut codings = Self::codings(headers);
        codings.next().is_some_and(|coding| coding.eq_ignore_ascii_case(Self::CHUNKED.as_bytes())) && codings.next().is_none()
    }
}

/// How a message this end sends is framed on the wire (RFC 9112 §6), settled
/// before any of it is written. The sending counterpart of [`BodyLength`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundFraming {
    /// Whether anything at all may follow the blank line.
    ///
    /// A 1xx, a 204 and a 304 are terminated by it, and so is every response
    /// to HEAD however it is labelled (RFC 9112 §6.3), and a 2xx to CONNECT,
    /// after which the connection carries tunnelled octets. A body written
    /// past it would frame nothing, and the peer would read it as the start
    /// of the next message. HEAD still carries the fields GET would have
    /// carried, so only the octets after the head are dropped, not the
    /// length that describes them.
    pub framed: bool,
    /// The `Content-Length` this end adds, for a message whose fields give no
    /// framing of their own.
    pub content_length: Option<u64>,
    /// Whether this end adds `Transfer-Encoding: chunked`, for a stream of
    /// unknown length where HTTP/1.1 is spoken at both ends.
    pub chunking: bool,
    /// Whether the body goes out in chunks: as the message's own
    /// `Transfer-Encoding` says, or because this end added it.
    pub chunked: bool,
    /// Whether the body ends where the connection closes: a response of
    /// unknown length that goes to or comes from HTTP/1.0, which has no
    /// chunked coding (RFC 9112 §6.3).
    pub delimiting: bool,
}

impl OutboundFraming {
    /// Whether a stream of unknown length may be ended by the last chunk:
    /// only where HTTP/1.1 is spoken at both ends.
    pub fn chunkable(message: &Message, request_version: Option<Version>) -> bool {
        message.version == Version::V1_1 && request_version != Some(Version::V1_0)
    }

    /// Whether `message` carries a stream whose length neither it nor its
    /// fields say, which has to be chunked, delimited by closing, or measured
    /// before it goes out.
    ///
    /// # Errors
    ///
    /// As [`common::Fields::content_length`].
    pub fn unmeasured(message: &Message, answering: Option<Method>, stream: Option<&BodyReader>) -> Result<bool, Error> {
        let tunnel = message.is_response() && message.opens_tunnel(answering);
        let framed = !message.is_bodyless(answering) && !tunnel;
        let encoded = message.headers.contains("transfer-encoding");
        let declared = common::Fields::content_length(&message.headers)?;

        Ok(framed && !encoded && declared.is_none() && stream.is_some_and(|reader| reader.length().is_none()))
    }

    /// Works out how `message` is framed, refusing one its peer could read
    /// as something else.
    ///
    /// `answering` is the method of the request a response answers, and
    /// `request_version` that request's version. `stream` is the body read as
    /// it is sent, if there is one; `length` is the body's length where it is
    /// known, and `carried` whether there is a body at all.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for `Transfer-Encoding` beside
    /// `Content-Length`, a transfer coding other than `chunked` alone,
    /// `Transfer-Encoding` in or to HTTP/1.0, either field on a 1xx, a 204 or
    /// a 2xx to `CONNECT` (RFC 9112 §6.1, RFC 9110 §8.6), a `Content-Length`
    /// that is not the length of the body, and a trailer RFC 9110 §6.5.1
    /// forbids; and as [`common::Fields::content_length`].
    pub fn plan(
        message: &Message,
        answering: Option<Method>,
        request_version: Option<Version>,
        stream: Option<&BodyReader>,
        length: Option<u64>,
        carried: bool,
    ) -> Result<Self, Error> {
        let headers = &message.headers;
        let encoded = headers.contains("transfer-encoding");
        let declared = common::Fields::content_length(headers)?;

        // A 1xx and a 204 are defined to carry no content, so neither framing
        // field may appear on one; a 304 may carry the Content-Length the
        // representation would have had, and so is left out of this.
        let unframed = matches!(message.status_code, Some(100..=199 | 204));
        let bodyless = matches!(message.status_code, Some(100..=199 | 204 | 304));
        let tunnel = message.is_response() && message.opens_tunnel(answering);
        let framed = !message.is_bodyless(answering) && !tunnel;
        let to_1_0 = message.version == Version::V1_0 || request_version == Some(Version::V1_0);

        let forbidden = message.trailers.as_ref().and_then(|trailers| trailers.iter().find(|(name, _)| common::Fields::forbidden_trailer(name)));
        let refused = if encoded && declared.is_some() {
            Some("Transfer-Encoding and Content-Length are both present".to_owned())
        } else if encoded && !BodyLength::understood(headers) {
            Some("Transfer-Encoding names a coding other than chunked alone".to_owned())
        } else if encoded && to_1_0 {
            Some("Transfer-Encoding cannot be sent in or to HTTP/1.0".to_owned())
        } else if (encoded || declared.is_some()) && (unframed || tunnel) {
            Some("a 1xx, a 204 and a 2xx to CONNECT carry neither Transfer-Encoding nor Content-Length".to_owned())
        } else if let (Some(declared), Some(length)) = (declared, length)
            && declared != length
            && !bodyless
            && (framed || carried)
        {
            Some(format!("Content-Length says {declared} octets but the body is {length}"))
        } else {
            forbidden.map(|(name, _)| format!("field {name:?} cannot appear in a trailer section"))
        };

        if let Some(reason) = refused {
            return Err(Error::Protocol(reason));
        }

        let unmeasured = Self::unmeasured(message, answering, stream)?;
        let chunkable = Self::chunkable(message, request_version);
        // RFC 9112 §7.1.2: only the chunked coding has room for a trailer
        // section. A message carrying one is chunked wherever that can be
        // done, rather than framed with a length that would drop it.
        let trailing = message.trailers.as_ref().is_some_and(|trailers| !trailers.is_empty()) && framed && !encoded && declared.is_none() && chunkable;
        let chunking = (unmeasured && chunkable) || trailing;

        // A body measured here goes out with its length, and so does an
        // empty response, so the peer does not wait for a body that is not
        // coming. An empty request says `Content-Length: 0` when its method
        // gives content a meaning — RFC 9110 §8.6 has a user agent send it
        // then, and §9.3.3 to §9.3.4 and RFC 5789 §2 define one for POST,
        // PUT and PATCH — and nothing otherwise, as most requests carry none.
        let measured = !encoded && declared.is_none() && !bodyless && !tunnel && (framed || carried) && !trailing;
        let enclosing = matches!(message.method, Some(Method::POST | Method::PUT | Method::PATCH));
        let content_length = match length {
            Some(length) if measured && carried => Some(length),
            Some(_) if measured && (message.is_response() || enclosing) => Some(0),
            _ => None,
        };

        Ok(Self { framed, content_length, chunking, chunked: framed && (encoded || chunking), delimiting: unmeasured && !chunkable && message.is_response() })
    }
}

/// The reading half of an HTTP/1.x connection: the transport's read side,
/// and whatever has been read from it and not yet consumed.
///
/// It is kept apart from the writing half so that a body can go on being read
/// — by a task of its own, while whoever received the message reads the body
/// a piece at a time — while a response, or the next request, is written.
pub struct H1Input<R> {
    /// The transport's read side.
    pub reader: R,
    /// Octets read and not yet consumed.
    pub buffer: Buffer,
}

/// Where a body being read a piece at a time stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// A body of known length, with this many octets still to come.
    Fixed(u64),
    /// A chunked body: inside a chunk with this many octets of it still to
    /// come, or between chunks with `None`.
    Chunked(Option<u64>),
    /// A body that ends with the connection.
    Close,
    /// The body has ended.
    Done,
}

impl Framing {
    /// How a body framed as `length` starts out.
    pub fn of(length: BodyLength) -> Self {
        match length {
            BodyLength::None => Self::Done,
            BodyLength::Fixed(size) => Self::Fixed(size),
            BodyLength::Chunked => Self::Chunked(None),
            BodyLength::Close => Self::Close,
        }
    }
}

impl<R> H1Input<R>
where
    R: AsyncRead + Unpin,
{
    /// Reads a field section, returning it and how many octets it occupied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past [`Limits::max_headers_size`],
    /// [`Error::Closed`] when the transport ends first, and otherwise as
    /// [`Buffer::fill`] and [`Field::parse_block`].
    pub async fn header_block(&mut self, limits: &H1Limits) -> Result<(Headers, usize), Error> {
        let max = limits.max_headers_size;
        let mut searched = 0usize;

        let (fields, consumed) = loop {
            if let Some(found) = Field::block_end(self.buffer.as_slice(), &mut searched) {
                break found;
            }

            if Line::partial_len(self.buffer.as_slice()) as u64 > max {
                return Err(Error::Limit(format!("header block exceeds {max} octets")));
            }

            if !self.buffer.fill(&mut self.reader, limits.read_timeout).await? {
                return Err(Error::Closed);
            }
        };

        if fields as u64 > max {
            return Err(Error::Limit(format!("header block exceeds {max} octets")));
        }

        let headers = Field::parse_block(&self.buffer.as_slice()[..fields], limits.max_header_count as usize)?;
        self.buffer.consume(consumed);

        Ok((headers, consumed))
    }

    /// Reads the next piece of a body, or `None` once it has ended.
    ///
    /// A piece is whatever of the body is already buffered, or arrives with
    /// the next read, up to [`Limits::stream_chunk_size`]: a chunk is handed
    /// over as it arrives rather than once it is whole.
    ///
    /// `budget` is what remains of [`Limits::max_message_size`] once the head
    /// has been counted, and every octet the body takes off the wire is spent
    /// from it — chunk size lines, extensions and the CRLF after each chunk
    /// included, so that a body of empty chunks or long extensions costs what
    /// it occupies (CVE-2024-22019 was the absence of exactly this).
    /// `received` counts the content, which is further held to
    /// [`Limits::max_message_body_size`]; each chunk size line, read whole
    /// however it arrived, is held to [`Limits::max_chunk_header_size`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the body goes past either ceiling or a
    /// chunk size line past [`Limits::max_chunk_header_size`],
    /// [`Error::Closed`] when the transport ends mid-body,
    /// [`Error::Protocol`] for chunk data not followed by CRLF, and otherwise
    /// as [`Buffer::require`], [`Chunk::parse_size`] and [`Buffer::fill`].
    pub async fn piece(&mut self, framing: &mut Framing, budget: &mut u64, received: &mut u64, limits: &H1Limits) -> Result<Option<Bytes>, Error> {
        let limit = limits.max_message_body_size;
        let most = (limits.stream_chunk_size.max(1)).min(usize::MAX as u64) as usize;

        loop {
            match *framing {
                Framing::Done => return Ok(None),

                Framing::Fixed(0) => {
                    *framing = Framing::Done;
                    return Ok(None);
                }

                Framing::Fixed(remaining) => {
                    // Refused before anything is read, whichever end this
                    // is: a declared length past the ceiling would otherwise
                    // be read in by a reader that holds it whole.
                    if received.saturating_add(remaining) > limit {
                        return Err(Error::Limit(format!("body of {} octets exceeds {limit}", received.saturating_add(remaining))));
                    }
                    if remaining > *budget {
                        return Err(Error::Limit(format!("body of {remaining} octets exceeds the {} octets left of the message", *budget)));
                    }

                    if self.buffer.is_empty() && !self.buffer.fill(&mut self.reader, limits.read_timeout).await? {
                        return Err(Error::Closed);
                    }

                    let size = (self.buffer.len() as u64).min(remaining).min(most as u64) as usize;
                    *framing = Framing::Fixed(remaining - size as u64);
                    *budget -= size as u64;
                    *received += size as u64;
                    return Ok(Some(self.buffer.take(size).freeze()));
                }

                Framing::Close => {
                    if self.buffer.is_empty() && !self.buffer.fill(&mut self.reader, limits.read_timeout).await? {
                        *framing = Framing::Done;
                        return Ok(None);
                    }

                    let size = self.buffer.len().min(most);
                    *received += size as u64;
                    if *received > limit || size as u64 > *budget {
                        return Err(Error::Limit(format!("body exceeds {limit} octets")));
                    }

                    *budget -= size as u64;
                    return Ok(Some(self.buffer.take(size).freeze()));
                }

                Framing::Chunked(None) => {
                    let line = limits.max_chunk_header_size as usize;

                    let end = Line::end(&mut self.buffer, &mut self.reader, line, limits.read_timeout).await?;
                    let size = Chunk::parse_line(&self.buffer.as_slice()[..end])?;
                    let start = end + 2;

                    if received.saturating_add(size as u64) > limit {
                        return Err(Error::Limit(format!("chunked body exceeds {limit} octets")));
                    }

                    // The size line, the data and the CRLF after it.
                    let occupied = match size {
                        0 => start as u64,
                        _ => (start as u64)
                            .checked_add(size as u64)
                            .and_then(|end| end.checked_add(2))
                            .ok_or_else(|| Error::Limit("chunk size is too large to address".into()))?,
                    };

                    if occupied > *budget {
                        return Err(Error::Limit(format!("chunked body exceeds the {} octets left of the message", *budget)));
                    }

                    *budget -= occupied;
                    self.buffer.consume(start);

                    *framing = match size {
                        0 => Framing::Done,
                        size => Framing::Chunked(Some(size as u64)),
                    };

                    if size == 0 {
                        return Ok(None);
                    }
                }

                Framing::Chunked(Some(0)) => {
                    self.buffer.require(&mut self.reader, 2, limits.read_timeout).await?;

                    if &self.buffer.as_slice()[..2] != b"\r\n" {
                        return Err(Error::Protocol("chunk data is not terminated by CRLF".into()));
                    }

                    self.buffer.consume(2);
                    *framing = Framing::Chunked(None);
                }

                Framing::Chunked(Some(remaining)) => {
                    if self.buffer.is_empty() && !self.buffer.fill(&mut self.reader, limits.read_timeout).await? {
                        return Err(Error::Closed);
                    }

                    let size = (self.buffer.len() as u64).min(remaining).min(most as u64) as usize;
                    *framing = Framing::Chunked(Some(remaining - size as u64));
                    *received += size as u64;
                    return Ok(Some(self.buffer.take(size).freeze()));
                }
            }
        }
    }

    /// Whether the transport holds octets nobody has read, asked once without
    /// waiting. What is found is gone, so this is for an input nothing will
    /// be read from again.
    fn waiting(&mut self) -> bool {
        let mut probe = [0u8; 1];
        let mut window = tokio::io::ReadBuf::new(&mut probe);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let polled = std::pin::Pin::new(&mut self.reader).poll_read(&mut context, &mut window);

        matches!(polled, std::task::Poll::Ready(Ok(()))) && !window.filled().is_empty()
    }

    /// Whether a whole chunked body has already arrived, taking in what the
    /// transport already has without waiting for more.
    ///
    /// A body sent along with its head usually reaches the buffer over a few
    /// reads that need no waiting. Reading those first lets it be taken whole
    /// — and refused whole, before anyone is handed it, if it breaks a rule —
    /// while a body that is large, or slow to arrive, is read a piece at a
    /// time. Once `bound` octets are buffered no further read is attempted.
    pub async fn arrived_whole(&mut self, bound: u64) -> bool {
        let mut scan = ChunkScan::default();
        loop {
            match scan.complete(self.buffer.as_slice()) {
                Some(false) if (self.buffer.len() as u64) < bound => {}
                complete => return complete.unwrap_or(false),
            }

            // Poll only once. A pending transport means the rest belongs
            // to the streaming reader, with no timer to allocate or await.
            let mut read = std::pin::pin!(self.buffer.fill(&mut self.reader, 0.0));
            let result = std::future::poll_fn(|context| std::task::Poll::Ready(read.as_mut().poll(context))).await;
            if !matches!(result, std::task::Poll::Ready(Ok(true))) {
                return false;
            }
        }
    }

    /// Reads the trailer section that ends a chunked body, holding it to
    /// what is left of `budget` and refusing a field RFC 9110 §6.5.1 forbids
    /// in a trailer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past the budget, [`Error::Protocol`] for a
    /// forbidden trailer, and otherwise as [`H1Input::header_block`].
    pub async fn trailers(&mut self, budget: &mut u64, limits: &H1Limits) -> Result<Option<Headers>, Error> {
        let (trailers, block) = self.header_block(limits).await?;

        if block as u64 > *budget {
            return Err(Error::Limit(format!("message exceeds {} octets", limits.max_message_size)));
        }
        *budget -= block as u64;

        // RFC 9110 §6.5.1: a trailer arrives after the message was framed and
        // routed, so one that would have changed either is refused rather
        // than handed on beside the fields.
        if let Some((name, _)) = trailers.iter().find(|(name, _)| common::Fields::forbidden_trailer(name)) {
            return Err(Error::Protocol(format!("field {name:?} cannot appear in a trailer section")));
        }

        Ok((!trailers.is_empty()).then_some(trailers))
    }

    /// Reads a body framed as `length` whole, with its trailer section.
    ///
    /// # Errors
    ///
    /// As [`H1Input::piece`] and [`H1Input::trailers`].
    pub async fn whole(&mut self, length: BodyLength, budget: &mut u64, limits: &H1Limits) -> Result<(Option<Bytes>, Option<Headers>), Error> {
        let mut framing = Framing::of(length);
        let mut received = 0;
        let mut body: Option<BytesMut> = None;
        let mut first: Option<Bytes> = None;

        // A declared length is reserved whole once a second piece shows the
        // body will be joined, so it grows no more than once. It is known by
        // then to be within the ceilings: `piece` refuses a length past them
        // before it reads anything.
        let declared = match length {
            BodyLength::Fixed(size) => usize::try_from(size).unwrap_or(0),
            _ => 0,
        };

        while let Some(piece) = self.piece(&mut framing, budget, &mut received, limits).await? {
            // A body that arrives as one piece is handed over without a copy.
            match (&mut body, first.take()) {
                (None, None) => first = Some(piece),
                (None, Some(earlier)) => {
                    let mut joined = BytesMut::with_capacity(declared.max(earlier.len() + piece.len()));
                    joined.extend_from_slice(&earlier);
                    joined.extend_from_slice(&piece);
                    body = Some(joined);
                }
                (Some(joined), _) => joined.extend_from_slice(&piece),
            }
        }

        let trailers = match length {
            BodyLength::Chunked => self.trailers(budget, limits).await?,
            _ => None,
        };

        let body = body.map(BytesMut::freeze).or(first).filter(|body| !body.is_empty());
        Ok((body, trailers))
    }

    /// Reads a body framed as `length` into `feed`, a piece at a time, as its
    /// reader takes them, and ends it with its trailer section.
    ///
    /// Reading waits while the reader has [`Limits::stream_chunk_size`]
    /// octets it has not taken, so a reader that stops stops the transport,
    /// and TCP's own flow control stops the peer. A reader that lets go of
    /// the body has the rest read and dropped, so that the connection can
    /// carry the next message: up to [`Limits::inline_body_size`] octets of
    /// it, for up to [`Limits::read_timeout`] in all. Past either the
    /// connection is given up, rather than spent on a body nobody reads.
    ///
    /// Returns whether the connection can go on: `false` when the body was
    /// not read to its end, which leaves no telling where the next message
    /// begins.
    ///
    /// # Errors
    ///
    /// Returns the error the body could not be read past, as
    /// [`H1Input::piece`] and [`H1Input::trailers`] give it. The feed is left
    /// open, so the caller can act on the error — a server records the status
    /// it owes the request — before failing the feed with it; the connection
    /// cannot go on either way.
    pub async fn feed(&mut self, feed: &BodyFeed, signal: Arc<BodySignal>, length: BodyLength, budget: u64, limits: H1Limits) -> Result<bool, Error> {
        let mut framing = Framing::of(length);
        let mut budget = budget;
        let mut received = 0;
        let ceiling = limits.stream_chunk_size.max(1);
        let mut marked = Vec::new();
        let mut discarded: u64 = 0;

        let ended = loop {
            // The reader marks the signal only on its first take after
            // `take_consumed`, so that is called before each look: a mark
            // that something else waiting on the signal (`cut_off`) took is
            // then made again by the reader's next take, never lost.
            loop {
                feed.take_consumed();
                if feed.queued() < ceiling || feed.abandoned() {
                    break;
                }
                signal.marked().await;
                signal.take(&mut marked);
            }

            if feed.abandoned() {
                break false;
            }

            // A read under way stops once the reader lets go. Nothing is
            // lost by it: `piece` and `trailers` consume only after their
            // last wait.
            let piece = tokio::select! {
                biased;
                piece = self.piece(&mut framing, &mut budget, &mut received, &limits) => piece?,
                () = Self::cut_off(feed, &signal) => break false,
            };

            match piece {
                Some(piece) => {
                    let length = piece.len() as u64;
                    if !feed.push(piece) {
                        discarded = length;
                        break false;
                    }
                }
                None => break true,
            }
        };

        if ended {
            let trailers = match length {
                BodyLength::Chunked => tokio::select! {
                    trailers = self.trailers(&mut budget, &limits) => Some(trailers?),
                    () = Self::cut_off(feed, &signal) => None,
                },
                _ => Some(None),
            };

            if let Some(trailers) = trailers {
                feed.finish(trailers);
                return Ok(length != BodyLength::Close);
            }
        }

        // The reader ended the body short — it arrived too slowly (see
        // `IncomingBody::pace`) — so reading past the rest at the same pace
        // would hold the connection just as long: give it up.
        if feed.ended() {
            return Ok(false);
        }

        // Nobody waits for the rest any more, so no reader holds the peer to
        // a rate: one deadline does, or a peer sending an octet just before
        // each read gives up would keep the transport open for days, even
        // past the end of the connection.
        let discarding = async {
            while let Some(piece) = self.piece(&mut framing, &mut budget, &mut received, &limits).await? {
                discarded += piece.len() as u64;
                if discarded > limits.inline_body_size {
                    return Ok(false);
                }
            }

            if length == BodyLength::Chunked {
                self.trailers(&mut budget, &limits).await?;
            }
            Ok(length != BodyLength::Close)
        };

        sync::Timeout::within(limits.read_timeout, discarding).await.unwrap_or(Ok(false))
    }

    /// Waits until the reader has let go of `feed`: dropped it, or ended it
    /// short, as it does when the body arrives too slowly (see
    /// [`IncomingBody::pace`]).
    ///
    /// The reader marks the signal as it lets go of the body, whatever it
    /// took before, so this is woken for it.
    ///
    /// [`IncomingBody::pace`]: crate::body::IncomingBody::pace
    pub async fn cut_off(feed: &BodyFeed, signal: &BodySignal) {
        let mut marked = Vec::new();

        while !feed.abandoned() {
            signal.marked().await;
            signal.take(&mut marked);
        }
    }
}

/// Where a half of a connection lent to a task comes back to: an
/// [`H1Input`] lent to a body being read, or an [`H1Output`] lent to one being
/// sent.
pub struct Lent<H> {
    /// The half once it is back, and whether the connection can go on.
    slot: std::sync::Mutex<Option<(H, bool)>>,
    /// Signalled when the half comes back.
    returned: tokio::sync::Notify,
}

impl<H> Lent<H> {
    /// An empty slot.
    pub fn new() -> Arc<Self> {
        Arc::new(Self { slot: std::sync::Mutex::new(None), returned: tokio::sync::Notify::new() })
    }

    /// Hands the half back.
    pub fn give_back(&self, half: H, usable: bool) {
        *Lock::on(&self.slot) = Some((half, usable));
        self.returned.notify_one();
    }

    /// The half, if it is already back.
    pub fn try_take_back(&self) -> Option<(H, bool)> {
        Lock::on(&self.slot).take()
    }

    /// Waits for the half to come back.
    pub async fn take_back(&self) -> (H, bool) {
        loop {
            self.back().await;
            if let Some(back) = self.try_take_back() {
                return back;
            }
        }
    }

    /// Waits until the half is back, and leaves it there, so that nothing is
    /// lost when this is dropped.
    pub async fn back(&self) {
        loop {
            let returned = self.returned.notified();
            if Lock::on(&self.slot).is_some() {
                return;
            }
            returned.await;
        }
    }
}

/// An [`H1Output`] out on loan to a body being sent, which goes back whichever
/// way that ends: done, failed or dropped part way. The connection can then
/// still be closed as it should, a TLS closure alert included (RFC 9112 §9.8).
struct Loan<W> {
    output: Option<H1Output<W>>,
    lent: Arc<Lent<H1Output<W>>>,
    patience: Arc<common::Patience>,
    /// Whether the body has gone out whole.
    whole: bool,
}

impl<W> Loan<W> {
    /// Notes how the send ended, `None` when it was made to give up.
    fn conclude(&mut self, sent: Option<Result<(), Error>>) {
        self.whole = matches!(sent, Some(Ok(())));
        // A server that takes no more of the body is not waiting for it, and
        // may be in the middle of its answer; one that was promised more and
        // will not get it may be.
        if let Some(Err(error)) = &sent
            && self.output.as_ref().is_some_and(|output| !output.failed)
        {
            self.patience.fail(error);
        }
        if let Some(output) = &mut self.output {
            output.failure = sent.and_then(Result::err);
        }
    }
}

impl<W> Drop for Loan<W> {
    fn drop(&mut self) {
        self.patience.end();
        if let Some(output) = self.output.take() {
            self.lent.give_back(output, self.whole);
        }
    }
}

/// A body being sent from a half lent to it.
struct Sending<H> {
    /// Where the half comes back to.
    lent: Arc<Lent<H>>,
    /// Has the send give up, and hand the half back at once. Dropping it does
    /// not.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// What reads wait for meanwhile.
    patience: Arc<common::Patience>,
}

impl<H> Sending<H> {
    /// Has the send give up.
    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// What is left to write of one message once its head has been composed: the
/// counterpart of a body being read.
pub struct Outgoing {
    /// The head, and whatever is small enough to go out with it.
    pub out: BytesMut,
    /// A large body held in memory, written on its own rather than copied.
    pub body: Option<Bytes>,
    /// What follows `body`: the end of its chunk, the last chunk and the
    /// trailer section.
    pub tail: BytesMut,
    /// A body read as it is sent, which follows `out` a piece at a time.
    pub stream: Option<BodyReader>,
    /// Whether the body is framed in chunks.
    pub chunked: bool,
    /// The trailer section of a streamed body, when there is one.
    pub trailers: Option<Headers>,
    /// The casing its field names are written in.
    pub case: HeaderCase,
}

impl Outgoing {
    /// Whether anything follows what goes out with the head, and so whether
    /// sending it may take as long as the peer, or the body's source, likes.
    pub fn lasts(&self) -> bool {
        self.body.is_some() || self.stream.is_some()
    }
}

/// The writing half of an HTTP/1.x connection: the counterpart of
/// [`H1Input`].
///
/// Kept apart from the reading half for the same reason: a request body can
/// go on being sent, by a task of its own, while the response to it is read.
pub struct H1Output<W> {
    /// The transport's write side.
    pub writer: W,
    /// In seconds, how long the peer may take nothing; see
    /// [`Limits::write_timeout`].
    pub write_timeout: f64,
    /// Whether the transport has failed to take something, as opposed to a
    /// body whose source failed.
    pub failed: bool,
    /// What the last body sent from it on loan failed with.
    pub failure: Option<Error>,
}

impl<W> H1Output<W>
where
    W: AsyncWrite + Unpin,
{
    /// The writing half over `writer`, which nothing has been written to.
    pub fn new(writer: W, write_timeout: f64) -> Self {
        Self { writer, write_timeout, failed: false, failure: None }
    }

    /// Writes octets without flushing.
    ///
    /// [`Limits::write_timeout`] is how long the peer may take nothing, so it
    /// starts again each time some of the octets are taken: a large body goes
    /// out whole to a peer that is slow but keeps reading.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] past [`Limits::write_timeout`], and
    /// [`Error::IO`] when the transport fails.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut rest = data;

        while !rest.is_empty() {
            let written = match sync::Timeout::within(self.write_timeout, self.writer.write(rest)).await {
                Ok(Ok(0)) => Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                Ok(written) => written.map_err(Error::from),
                Err(elapsed) => Err(elapsed.into()),
            };
            self.failed = written.is_err();
            rest = &rest[written?..];
        }

        Ok(())
    }

    /// Writes octets and flushes.
    ///
    /// # Errors
    ///
    /// As [`H1Output::write`].
    pub async fn write_flushed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.write(data).await?;
        self.flush().await
    }

    /// Flushes whatever the transport has buffered.
    ///
    /// # Errors
    ///
    /// As [`H1Output::write`].
    pub async fn flush(&mut self) -> Result<(), Error> {
        let flushed = match sync::Timeout::within(self.write_timeout, self.writer.flush()).await {
            Ok(flushed) => flushed.map_err(Error::from),
            Err(elapsed) => Err(elapsed.into()),
        };
        self.failed = flushed.is_err();
        flushed
    }

    /// Writes the whole of `outgoing` and flushes, gathering pieces of up to
    /// `gather` octets; see [`H1Output::send_stream`].
    ///
    /// # Errors
    ///
    /// As [`H1Output::write`] and [`H1Output::send_stream`]. The message is
    /// then left unfinished.
    pub async fn deliver(&mut self, outgoing: &mut Outgoing, gather: usize) -> Result<(), Error> {
        if let Some(stream) = outgoing.stream.take() {
            let trailers = outgoing.trailers.take();
            return self.send_stream(&mut outgoing.out, stream, outgoing.chunked, trailers, outgoing.case, gather).await;
        }

        let Some(body) = outgoing.body.take() else {
            return self.write_flushed(&outgoing.out).await;
        };

        self.write(&outgoing.out).await?;
        if outgoing.tail.is_empty() {
            return self.write_flushed(&body).await;
        }
        self.write(&body).await?;
        self.write_flushed(&outgoing.tail).await
    }

    /// Writes a streamed body after a head already in `out`, a piece at a
    /// time.
    ///
    /// Pieces up to `gather` octets are gathered in `out` and written together; a larger one is handed to the transport on its own
    /// rather than copied. Whatever is gathered is flushed whenever the
    /// source pauses, so a body produced over time reaches the peer as it is
    /// produced. With `chunked`, each piece is framed as a chunk and the body
    /// ends with the last chunk and a trailer section: `trailers`, followed by
    /// the one the stream ended with ([`BodyReader::end_trailers`]). Without,
    /// there is nowhere to put one, and neither is sent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the source fails or ends short of its
    /// length, and otherwise as [`H1Output::write`]. The body is then
    /// left unfinished, which is what tells the peer it is incomplete.
    pub async fn send_stream(
        &mut self,
        out: &mut BytesMut,
        reader: BodyReader,
        chunked: bool,
        trailers: Option<Headers>,
        case: HeaderCase,
        gather: usize,
    ) -> Result<(), Error> {
        let mut reader = reader;

        loop {
            let piece = match reader.next(false).await? {
                Piece::Pending => {
                    self.write_flushed(out).await?;
                    out.clear();
                    reader.next(true).await?
                }
                piece => piece,
            };

            let Piece::Data(data) = piece else {
                break;
            };

            if chunked {
                Chunk::write_size(data.len() as u64, out);
            }

            if data.len() <= gather {
                out.extend_from_slice(&data);
            } else {
                self.write(out).await?;
                out.clear();
                self.write(&data).await?;
            }

            if chunked {
                out.extend_from_slice(b"\r\n");
            }

            if out.len() >= gather {
                self.write(out).await?;
                out.clear();
            }
        }

        if chunked {
            out.extend_from_slice(b"0\r\n");
            if let Some(trailers) = reader.end_trailers(trailers) {
                Field::write_all(&trailers, case, out)?;
            }
            out.extend_from_slice(b"\r\n");
        }

        self.write_flushed(out).await
    }
}

/// One request awaiting its response.
///
/// A client remembers one as it sends a request and takes it back as the
/// answer arrives; a server does the reverse. What is kept is what a response
/// cannot be framed or coded without: the method that asked for it, the best
/// coding the request said it would take, and the version it was sent in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange {
    /// The method of the request.
    pub method: Method,
    /// The best coding the request's `Accept-Encoding` permits.
    pub accepted: Option<Compression>,
    /// The version the request was sent in.
    ///
    /// An HTTP/1.0 request is owed an answer it can read: no
    /// `Transfer-Encoding` (RFC 9112 §6.1), and an explicit `keep-alive` when
    /// the connection is to stay up (RFC 9112 §9.3).
    pub version: Version,
}

impl Exchange {
    /// An exchange for a request with `method` in `version`, permitting
    /// `accepted`.
    pub fn new(method: Method, accepted: Option<Compression>, version: Version) -> Self {
        Self { method, accepted, version }
    }

    /// The exchange a received request opens, or `None` for a response.
    pub fn of(message: &Message) -> Option<Self> {
        Some(Self::new(message.method?, message.accepted(), message.version))
    }
}

/// A failure to receive a message, carrying the status a server owes the
/// peer for it.
///
/// What each step of [`H1Connection::receive_message`] fails with, so that
/// the status each refusal is answered with travels with the error that
/// caused it rather than being worked out again where the answer is sent.
#[derive(Debug)]
pub struct Refused {
    /// What went wrong.
    pub error: Error,
    /// The status a server answers with before closing: 400 for something
    /// malformed, 413 or 431 for something too large, and so on. `None` when
    /// there is nobody to answer — a transport that closed or failed — or
    /// nothing the peer did wrong.
    pub status: Option<u16>,
}

impl Refused {
    /// A failure answered with `status`.
    pub fn new(error: Error, status: u16) -> Self {
        Self { error, status: Some(status) }
    }

    /// A failure answered with what [`Refused::status`] picks for it.
    pub fn of(error: Error, limit: u16) -> Self {
        let status = Self::status(&error, limit);
        Self { error, status }
    }

    /// The status a server answers a request that failed with `error`, or
    /// `None` when there is no one left to answer.
    ///
    /// A malformed request is the client's fault and is answered with 400,
    /// and one past a ceiling with `limit` — whichever of 413 or 431 names
    /// the part that was too large. A transport that closed, timed out or
    /// failed has nobody listening.
    pub fn status(error: &Error, limit: u16) -> Option<u16> {
        match error {
            Error::Protocol(_) => Some(400),
            Error::Limit(_) => Some(limit),
            Error::Version(_) => Some(505),
            _ => None,
        }
    }
}

/// A failure nobody is owed an answer for.
impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self { error, status: None }
    }
}

/// A message head as the first step of [`H1Connection::receive_message`]
/// read it: the receiving counterpart of what [`H1Connection::write_head`]
/// writes. Private, as the steps that make and take it are.
#[derive(Debug)]
struct InboundHead {
    /// The message, its start line and field section filled in and no body
    /// yet.
    message: Message,
    /// The method of the request a response answers, which some responses
    /// cannot be framed without; `None` for a request.
    answering: Option<Method>,
    /// How many octets the head took: the start line, the field section, and
    /// the blank line that ends it.
    size: u64,
}

/// What sending a composed message means for the exchanges in progress; see
/// [`H1Connection::record`].
struct Composed {
    method: Option<Method>,
    version: Version,
    informational: bool,
    status_code: Option<u16>,
    /// Whether it accepts a `CONNECT`.
    tunnel: bool,
    /// Whether it waited for `100 Continue`.
    expecting: bool,
}

/// What a client gathers on the way to the final response of one request.
struct Answers {
    /// Where interim responses are posted as they arrive.
    delivery: Option<crate::types::Interim>,
    /// Those kept, to be handed back with the final response.
    informational: Vec<Message>,
    /// How many more interim responses are allowed.
    left: u32,
}

impl Answers {
    /// Takes in one response: hands the final one back with the interim ones
    /// before it, and keeps and posts any other.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] for one interim response too many.
    fn take(&mut self, mut response: Message) -> Result<Option<Message>, Error> {
        if !response.is_informational() {
            response.informational = std::mem::take(&mut self.informational);
            return Ok(Some(response));
        }

        if self.informational.len() < Message::MAX_INFORMATIONAL {
            if let Some(delivery) = &self.delivery {
                delivery.post_message(&response);
            }
            self.informational.push(response);
        }

        self.left = self.left.checked_sub(1).ok_or_else(|| Error::Limit("the server sent more interim responses than allowed without a final one".into()))?;
        Ok(None)
    }
}

/// A request on a server connection whose body is being read as it
/// arrives, while the handler may already be answering it.
#[derive(Debug, Clone)]
pub struct StreamedRequest {
    /// How many earlier requests are still to be answered before this one.
    pub ahead: usize,
    /// The status the request is owed if its body fails as it arrives (413
    /// or 400), set before the reader is told.
    pub owed: Arc<std::sync::OnceLock<u16>>,
}

/// An HTTP/1.0 or HTTP/1.1 connection.
///
/// One message at a time in each direction. As a client it may pipeline, up to
/// [`Limits::max_concurrent_streams`] requests awaiting a response, and it
/// remembers each request's method so the matching response can be framed.
///
/// The connection can be handed over to another protocol with
/// [`H1Connection::upgrade`], which gives up the transport along with whatever
/// has already been buffered.
pub struct H1Connection<T> {
    /// The writing half; `None` while a request body is being sent from it.
    output: Option<H1Output<WriteHalf<T>>>,
    /// The request body being sent while the connection is read, if there is
    /// one.
    sent: Option<Sending<H1Output<WriteHalf<T>>>>,
    /// Why the last request did not go out whole, when its response came all
    /// the same; what the next [`H1Connection::settle`] reports.
    unsent: Option<Error>,
    /// The reading half; `None` while a body is being read from it.
    input: Option<H1Input<ReadHalf<T>>>,
    lent: Arc<Lent<H1Input<ReadHalf<T>>>>,
    signal: Arc<BodySignal>,
    role: Role,
    version: Version,
    id: ConnectionID,
    client: Option<std::net::SocketAddr>,
    limits: H1Limits,
    scratch: BytesMut,
    pending: VecDeque<Exchange>,
    /// A request whose body is being read as it arrives.
    streamed: Option<StreamedRequest>,
    closing: bool,
    /// A body was not read to its end, so nothing more can be read: what
    /// follows in the transport may be the rest of that body.
    broken: bool,
    /// A message was refused part way, so the rest of it may still be
    /// arriving when the connection closes; see [`H1Connection::linger`].
    refused: bool,
    /// Octets of a message have been consumed and the rest of it has not:
    /// set for as long as one is being read, so that it stays set when the
    /// receive is dropped part way.
    receiving: bool,
    /// Octets of a message may have gone out and the rest of it has not: set
    /// for as long as one is being written, and left set when that fails or
    /// is dropped part way.
    sending: bool,
    /// A `101 (Switching Protocols)` or a `2xx` to `CONNECT` went out or
    /// came in, so the transport now carries another protocol or a tunnel
    /// (RFC 9110 §7.8, §9.3.6): nothing more is read or written as HTTP/1.x,
    /// and only [`H1Connection::upgrade`] can hand the transport over.
    switched: bool,
    request_finalizer: crate::finalizer::RequestFinalizer,
    response_finalizer: crate::finalizer::ResponseFinalizer,
    security: Security,
    /// In seconds, how long a client waits for `100 Continue` before it
    /// sends the content of a request that asked for one; zero sends it at
    /// once. See [`H1Connection::with_expect_timeout`].
    expect_timeout: f64,
    /// Responses read while a request was being sent — the answer to its
    /// `Expect: 100-continue` — and handed out by the next receives.
    stashed: VecDeque<Message>,
}

impl<T> H1Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// A connection over a transport nothing has been read from yet.
    pub fn new(transport: T, role: Role, id: ConnectionID, limits: impl Into<H1Limits>) -> Self {
        let limits = limits.into();
        Self::resume(transport, role, id, limits, Buffer::new())
    }

    /// A connection over a transport that has already been read from.
    ///
    /// This is what version sniffing needs: the octets read to decide the
    /// version are handed over rather than lost.
    pub fn resume(transport: T, role: Role, id: ConnectionID, limits: impl Into<H1Limits>, buffer: Buffer) -> Self {
        let limits = limits.into();
        let mut buffer = buffer;
        buffer.set_chunk_size(limits.read_chunk_size as usize);

        let (reader, writer) = tokio::io::split(transport);

        Self {
            output: Some(H1Output::new(writer, limits.write_timeout)),
            sent: None,
            unsent: None,
            input: Some(H1Input { reader, buffer }),
            lent: Lent::new(),
            signal: BodySignal::single(),
            role,
            version: Version::V1_1,
            id,
            client: None,
            limits,
            scratch: BytesMut::new(),
            pending: VecDeque::new(),
            streamed: None,
            closing: false,
            broken: false,
            refused: false,
            receiving: false,
            sending: false,
            switched: false,
            request_finalizer: crate::finalizer::RequestFinalizer::default(),
            response_finalizer: crate::finalizer::ResponseFinalizer::new(None),
            security: Security::default(),
            expect_timeout: 0.0,
            stashed: VecDeque::new(),
        }
    }

    /// Sets which HTTP/1.x version this end speaks.
    ///
    /// HTTP/1.0 and HTTP/1.1 share one connection type, so unlike HTTP/2 and
    /// HTTP/3 the version cannot be read off the type; this is where what was
    /// negotiated or configured is carried in. A connection told nothing speaks
    /// [`Version::V1_1`].
    ///
    /// This is what this end puts in the messages it originates — a server
    /// sends its own version rather than echoing the request's, so a `V1_1`
    /// connection answers an HTTP/1.0 request with `HTTP/1.1`.
    ///
    /// # Panics
    ///
    /// Never, but a version that is not HTTP/1.x is ignored: this connection
    /// cannot speak one, and [`StartLine::write`] would refuse every message.
    pub fn with_version(mut self, version: Version) -> Self {
        if version.major() == 1 {
            self.version = version;
        }
        self
    }

    /// The ceilings this connection holds itself to.
    pub fn limits(&self) -> H1Limits {
        self.limits
    }

    /// Attaches the finalisation applied to requests on the way out.
    ///
    /// What finalising a request means is the finalizer's business, not this
    /// connection's: a connection frames messages and knows nothing of what an
    /// endpoint owes them.
    pub fn with_request_finalizer(mut self, finalizer: crate::finalizer::RequestFinalizer) -> Self {
        self.request_finalizer = finalizer;
        self
    }

    /// Sets how long, in seconds, a client waits for `100 Continue` before
    /// it sends the content of a request carrying `Expect: 100-continue`
    /// (RFC 9110 §10.1.1). Zero, the default, sends the content at once.
    ///
    /// While it waits, the head alone has gone out. A `100 Continue` sends
    /// the content on; so does the wait running out, since the server may
    /// not know `Expect` at all, and RFC 9110 lets a client go ahead after
    /// waiting a while. A final response instead — a `401` or `413`, say —
    /// means the server does not want the content, and it is never sent:
    /// the response is what the next receive returns, and the connection is
    /// marked for closing, since the server cannot tell where the request
    /// it announced would have ended (RFC 9110 §10.1.1 leaves the client to
    /// close or to send the content anyway; closing wastes nothing).
    ///
    /// The interim response, too, is handed out by the next receive, so a
    /// caller sees every response the server sent, in order. The wait
    /// happens only when nothing else is in flight on the connection and no
    /// earlier body is still being read; otherwise the content goes at once.
    pub fn with_expect_timeout(mut self, seconds: f64) -> Self {
        self.expect_timeout = seconds;
        self
    }

    /// Waits for the answer to an `Expect: 100-continue` whose head has
    /// gone out: `true` to send the content, `false` when a final response
    /// came instead, which is then stashed for the next receive.
    ///
    /// Other interim responses (a `103`, say) may come first; each is
    /// stashed too, and the wait for the answer starts again after it.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::receive_from_wire`], [`Error::Closed`] when the
    /// server closes before answering, and [`Error::Limit`] when it sends
    /// more than [`Message::MAX_INFORMATIONAL`] interim responses before
    /// answering.
    pub async fn await_continue(&mut self) -> Result<bool, Error> {
        let timeout = self.expect_timeout;

        for _ in 0..=Message::MAX_INFORMATIONAL {
            let input = self.input.as_mut().ok_or(Error::Closed)?;

            // Only the arrival of the first octet is waited for under the
            // timeout: a read cut off by it loses nothing, since what it read
            // stays in the buffer. The response itself is then read whole,
            // under the connection's own timeouts.
            if input.buffer.is_empty() {
                match input.buffer.fill(&mut input.reader, timeout).await {
                    Ok(true) => {}
                    Ok(false) => return Err(Error::Closed),
                    Err(Error::Timeout(_)) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }

            // From the wire, not the stash: what is stashed has been seen.
            let response = self.receive_from_wire().await?;
            let interim = response.is_informational();
            let go_on = interim && response.status_code == Some(Expectation::STATUS);
            self.stashed.push_back(response);

            if go_on {
                return Ok(true);
            }
            if !interim {
                return Ok(false);
            }
        }

        self.closing = true;
        Err(Error::Limit(format!("more than {} interim responses came before the answer to Expect", Message::MAX_INFORMATIONAL)))
    }

    /// Attaches the finalisation applied to responses on the way out.
    ///
    /// The counterpart of [`H1Connection::with_request_finalizer`], and for the
    /// same reason.
    pub fn with_response_finalizer(mut self, finalizer: crate::finalizer::ResponseFinalizer) -> Self {
        self.response_finalizer = finalizer;
        self
    }

    /// Attaches what the handshake settled, to be stamped on every message
    /// this connection receives.
    pub fn with_security(mut self, security: Security) -> Self {
        self.security = security;
        self
    }

    /// Attaches the address the peer connected from, to be stamped on every
    /// request this connection receives.
    ///
    /// A client connection is told none, and neither is one over a Unix
    /// socket, so [`Message::client`] stays absent on both.
    pub fn with_client(mut self, client: Option<std::net::SocketAddr>) -> Self {
        self.client = client;
        self
    }

    /// How much the read buffer has allocated.
    pub fn buffer_capacity(&self) -> usize {
        self.input.as_ref().map_or(0, |input| input.buffer.capacity())
    }

    /// How much the write buffer has allocated.
    pub fn scratch_capacity(&self) -> usize {
        self.scratch.capacity()
    }

    /// Gives up the transport and the read buffer, for another protocol to take over.
    ///
    /// This is how a `101 Switching Protocols` is followed through: whatever
    /// the peer sent after the handshake is already buffered and must not be
    /// dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] while a body is still being read from the
    /// connection, or when one was not read to its end, since what follows is
    /// not the other protocol's then ([`H1Connection::recover`] waits for the
    /// body); and the same for a message being sent.
    pub fn upgrade(self) -> Result<(T, Buffer), Error> {
        let returned = || self.lent.try_take_back().filter(|(_, usable)| *usable).map(|(input, _)| input);
        let input = self.input.or_else(returned).ok_or_else(|| Error::Protocol("a body is still being read from the connection".into()))?;
        let output = self.output.filter(|_| !self.sending).ok_or_else(|| Error::Protocol("a message has not been sent whole on the connection".into()))?;
        Ok((input.reader.unsplit(output.writer), input.buffer))
    }

    /// Waits for the reading half to come back from a body that was being
    /// read, which it does once that body has ended.
    ///
    /// A body that could not be read to its end leaves no telling where the
    /// next message begins, so the connection is then marked for closing, and
    /// nothing more is read from it, at either end: a client that read on
    /// would take the rest of a body for the next response, which a server
    /// could fill with a response of its choosing. The same goes for a
    /// message whose receive was dropped part way.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when nothing more can be read.
    pub async fn recover(&mut self) -> Result<(), Error> {
        if self.input.is_none() {
            let (input, usable) = self.lent.take_back().await;
            self.regain(input, usable);
        }

        if self.broken { Err(Error::Closed) } else { Ok(()) }
    }

    /// Takes the reading half back if it is there to take, without waiting;
    /// see [`H1Connection::recover`].
    pub fn take_back(&mut self) {
        if self.input.is_none()
            && let Some((input, usable)) = self.lent.try_take_back()
        {
            self.regain(input, usable);
        }
    }

    /// Holds the reading half again. One that is not `usable` was left part
    /// way through a body, so nothing more is read from it.
    fn regain(&mut self, input: H1Input<ReadHalf<T>>, usable: bool) {
        self.input = Some(input);

        if !usable {
            self.closing = true;
            self.broken = true;
        }
    }

    /// Reads and discards what the client still sends after the last
    /// response, once the writing side is closed, for at most
    /// [`H1Limits::linger_timeout`]: the staged close of RFC 9112 §9.6 (see
    /// [`common::Linger`]).
    ///
    /// Does nothing when everything the client sent was read and it has sent
    /// nothing since, which is how most connections end: there is nothing a
    /// reset could be the answer to, and waiting would only hold the
    /// connection's place.
    async fn linger(&mut self) {
        let timeout = self.limits.linger_timeout;
        if !self.role.is_server() || !sync::Timeout::armed(timeout) {
            return;
        }

        let _ = sync::Timeout::within(timeout, async {
            let whole = self.recover().await.is_ok() && !self.refused;
            let Some(input) = self.input.as_mut() else {
                return;
            };

            if whole && input.buffer.is_empty() && !input.waiting() {
                return;
            }
            common::Linger::drain(&mut input.reader, timeout).await;
        })
        .await;
    }

    /// The reading half, once it is back from a body that was being read; see
    /// [`H1Connection::recover`].
    ///
    /// Nothing more is read either once the connection has switched
    /// protocols — what follows is the other protocol's — or, on a server,
    /// once it is closing: RFC 9112 §9.6 has a server that received a
    /// `close` process no further request on the connection, even one the
    /// client pipelined before it heard the answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the connection cannot go on.
    pub async fn reclaim(&mut self) -> Result<&mut H1Input<ReadHalf<T>>, Error> {
        self.recover().await?;

        if self.switched || (self.closing && self.role.is_server()) {
            return Err(Error::Closed);
        }

        self.input.as_mut().ok_or(Error::Closed)
    }

    /// Whether a connection that has sat unused since its last exchange is
    /// still fit to carry a request: nothing awaits an answer, nothing has
    /// arrived since, and the peer has not closed it.
    ///
    /// A server may close an idle connection at any time, or write something
    /// first — a `408` before closing, say. A request sent then would fail,
    /// or be answered with what the server wrote for nobody. This polls the
    /// transport once without waiting: anything at all — octets, the end of
    /// the stream, an error — means the connection is not quiet, and it is
    /// marked for closing. It narrows the window to the moment between the
    /// check and the request reaching the server, and cannot close it.
    pub fn quiet(&mut self) -> bool {
        use std::task::{Context, Poll, Waker};

        if !Connection::reusable(self) || !self.pending.is_empty() {
            return false;
        }

        let Some(input) = self.input.as_mut() else {
            return false;
        };

        if !input.buffer.is_empty() {
            self.closing = true;
            return false;
        }

        let mut probe = [0u8; 1];
        let mut window = tokio::io::ReadBuf::new(&mut probe);
        let mut context = Context::from_waker(Waker::noop());

        match std::pin::Pin::new(&mut input.reader).poll_read(&mut context, &mut window) {
            Poll::Pending => true,
            Poll::Ready(_) => {
                self.closing = true;
                false
            }
        }
    }

    /// The writing half, unless a request body is being sent from it.
    fn output(&mut self) -> Result<&mut H1Output<WriteHalf<T>>, Error> {
        self.output.as_mut().ok_or(Error::Closed)
    }

    /// Writes octets without flushing.
    ///
    /// # Errors
    ///
    /// As [`H1Output::write`], and [`Error::Closed`] while a request body is
    /// being sent.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        self.output()?.write(data).await
    }

    /// Writes octets and flushes.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::write`].
    pub async fn write_flushed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.output()?.write_flushed(data).await
    }

    /// Flushes whatever the transport has buffered.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::write`].
    pub async fn flush(&mut self) -> Result<(), Error> {
        self.output()?.flush().await
    }

    /// Answers with a bare status and marks the connection for closing.
    ///
    /// Used where the request could not be parsed, so there is no telling
    /// where the next one would begin.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::send_message`].
    pub async fn reject(&mut self, status_code: u16) -> Result<(), Error> {
        self.closing = true;
        self.send_message(Message::response(status_code, self.version)).await
    }

    /// How many requests may be in flight at once.
    ///
    /// It bounds the pipeline in both directions: what a client may send
    /// before the first answer arrives, and how many received requests a
    /// server remembers before it starts answering them.
    pub fn pipeline_depth(&self) -> usize {
        (self.limits.max_concurrent_streams as usize).max(1)
    }

    /// The coding the exchange a message belongs to permits.
    ///
    /// A server answers from the request it is about to answer, which is the
    /// one at the front of the pipeline. A client has no exchange to consult —
    /// nothing tells it what an origin accepts — and so permits nothing, which
    /// is what leaves [`Compression::Auto`] sending a request body as it
    /// stands.
    pub fn accepted(&self, message: &Message) -> Option<Compression> {
        message.is_response().then(|| self.pending.front()?.accepted).flatten()
    }

    /// The method of the request a message is answering, if it is answering
    /// one.
    ///
    /// The counterpart of [`H1Connection::accepted`], for the other thing a
    /// response cannot be framed without: a response to `HEAD` carries no
    /// body however it is labelled, and only the exchange says which method
    /// asked.
    pub fn answering(&self, message: &Message) -> Option<Method> {
        message.is_response().then(|| self.pending.front().map(|exchange| exchange.method)).flatten()
    }

    /// Writes one whole message: start line, fields, and body.
    ///
    /// A client-side request is finalised first, so it carries the authority
    /// the connection was dialled with. A server-side response is stamped with
    /// what the transport turned out to be and then finalised, so `Date`,
    /// `Server` and — over a secure transport alone — the HSTS policy are
    /// attached.
    ///
    /// The body is framed as the fields already say, and `Content-Length` is
    /// added when neither `Transfer-Encoding` nor an existing `Content-Length`
    /// says otherwise and the message admits one: never on a 1xx, a 204, a
    /// 304 or a 2xx to `CONNECT`, and on a response to `HEAD` only when it
    /// carries the body a `GET` would have been sent. Bodies up to
    /// [`Limits::inline_body_size`] go out together with the head; a larger
    /// one is handed to the transport on its own rather than copied, chunked
    /// or not.
    ///
    /// A message that carries `Connection: close` marks the connection for
    /// closing, as RFC 9112 §9.6 asks of both ends, and so does an answer
    /// refusing a `CONNECT`, as RFC 9931 §8 asks. A final message sent
    /// on a connection that is closing says `close`, beside whatever else
    /// its `Connection` lists. A response to an HTTP/1.0 request on a
    /// connection that is staying up says `keep-alive`, without which the
    /// HTTP/1.0 client would close it — RFC 9112 §9.3.
    ///
    /// A request is given the `Host` RFC 9112 §3.2 requires, as
    /// [`Routing::address`] says. A `101 (Switching Protocols)`, and a `2xx`
    /// to `CONNECT`, hand the connection over to another protocol or a
    /// tunnel: nothing more is sent or received on it as HTTP/1.x, and
    /// [`H1Connection::upgrade`] is what takes the transport on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] for a request on a client connection that is
    /// closing or that has received octets nothing asked for, and for any
    /// message once the connection has switched protocols or an earlier
    /// message was cut off part way, [`Error::Invalid`] for a request [`Routing::address`]
    /// refuses and for a 1xx to an HTTP/1.0 request (RFC 9110 §15.2), [`Error::Limit`] when more than [`H1Connection::pipeline_depth`]
    /// requests are already awaiting a response or when an HTTP/1.0 request's
    /// stream of unknown length, which has to be measured before it is sent,
    /// runs past [`H1Limits::max_message_body_size`], [`Error::IO`] when a
    /// [`Body::File`] cannot be read, and [`Error::Protocol`] for a message
    /// framed in a way its peer could read as something else:
    /// `Transfer-Encoding` beside `Content-Length`, a transfer coding other
    /// than `chunked` alone, `Transfer-Encoding` in or to HTTP/1.0, either
    /// field on a 1xx, a 204 or a 2xx to `CONNECT` (RFC 9112 §6.1, RFC 9110
    /// §8.6), a `Content-Length` that is not the length of the body, and a
    /// trailer RFC 9110 §6.5.1 forbids. Otherwise as [`StartLine::write`],
    /// [`Field::write`] and [`H1Connection::write_flushed`].
    pub async fn send_message(&mut self, message: Message) -> Result<(), Error> {
        let Some((mut outgoing, composed)) = self.compose(message).await? else {
            return Ok(());
        };

        // Marked closing for as long as octets are going out: a send cut off
        // part way — by an error, or by the send deadline dropping this
        // future — leaves the peer reading the rest of the message from
        // whatever comes next, so the connection cannot carry another.
        let closing = std::mem::replace(&mut self.closing, true);
        let gather = self.limits.inline_body_size as usize;
        let sent = self.output()?.deliver(&mut outgoing, gather).await;
        self.keep_scratch(outgoing.out);

        sent?;
        self.closing = closing;
        self.sending = false;
        self.record(&composed);
        Ok(())
    }

    /// Keeps the buffer a message was composed in for the next one.
    fn keep_scratch(&mut self, mut out: BytesMut) {
        out.clear();
        common::Buffer::reclaim_bytes(&mut out, self.limits.idle_capacity as usize);
        self.scratch = out;
    }

    /// Settles what a message that has gone out means for the exchanges in
    /// progress: a request now awaits its response, a final response answers
    /// the oldest request, and a switch ends HTTP/1.x here.
    fn record(&mut self, composed: &Composed) {
        // RFC 9110 §15.2.2 and §9.3.6: the transport now carries what the
        // upgrade or the tunnel put on it.
        if self.role.is_server() && (composed.status_code == Some(101) || composed.tunnel) {
            self.switched = true;
        }

        match composed.method {
            // An exchange that waited for `100 Continue` was queued then.
            Some(_) if composed.expecting => {}
            Some(method) => self.pending.push_back(Exchange::new(method, None, composed.version)),
            None if self.role.is_server() && !composed.informational => {
                self.pending.pop_front();
                self.streamed = match self.streamed.take() {
                    Some(StreamedRequest { ahead: 0, .. }) | None => None,
                    Some(StreamedRequest { ahead, owed }) => Some(StreamedRequest { ahead: ahead - 1, owed }),
                };
            }
            None => {}
        }
    }

    /// Sends a request and waits for its final response, which may come, and
    /// is handed over, before the request has gone out whole: the HTTP/1.x
    /// counterpart of [`H2Connection::request`](crate::versions::h2::H2Connection::request).
    ///
    /// Interim (1xx) responses on the way are posted to the request's
    /// [`Message::interim`] as they arrive, and the first
    /// [`Message::MAX_INFORMATIONAL`] are handed back as
    /// [`Message::informational`].
    ///
    /// RFC 9112 §9.5 has a client watch for a response while it sends, so a
    /// body that takes a while is sent while the connection is read. What
    /// happens to the rest of it once the final response is here:
    ///
    /// - A response outside 2xx that closes the connection says that the
    ///   server wants no more of it: sending stops at once (§9.5).
    /// - Otherwise it goes on being sent, by a task of its own held to
    ///   [`Limits::send_timeout`], since the server may be answering as it
    ///   reads. [`H1Connection::settle`] waits for it, and until then the
    ///   connection takes no other request.
    ///
    /// A server that answers, closes and so fails the send is heard all the
    /// same: the response it sent first is what this returns.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past `max_interim` interim responses,
    /// [`Error::Closed`] when the server closes without a final one, and
    /// otherwise as [`H1Connection::send_message`] and
    /// [`H1Connection::receive_message`]. The connection cannot be used again
    /// then, nor after this is dropped part way.
    pub async fn request(&mut self, request: Message, max_interim: u32) -> Result<Message, Error> {
        let mut answers = Answers { delivery: request.interim.clone().filter(|_| request.is_request()), informational: Vec::new(), left: max_interim };
        let timeout = self.limits.send_timeout;

        let composed = {
            let composing = std::pin::pin!(self.compose(request));
            sync::Timeout::within(timeout, composing).await??
        };
        // Nothing is left to send when the answer to `Expect` was final.
        let Some((mut outgoing, composed)) = composed else {
            return self.answer(&mut answers).await;
        };

        let gather = self.limits.inline_body_size as usize;
        if !outgoing.lasts() {
            let closing = std::mem::replace(&mut self.closing, true);
            sync::Timeout::within(timeout, self.output()?.deliver(&mut outgoing, gather)).await??;
            self.keep_scratch(outgoing.out);
            self.closing = closing;
            self.sending = false;
            self.record(&composed);
            return self.answer(&mut answers).await;
        }

        self.record(&composed);
        self.unsent = None;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (lent, patience) = (Lent::new(), common::Patience::new());
        let mut loan = Loan { output: self.output.take(), lent: lent.clone(), patience: patience.clone(), whole: false };
        self.sent = Some(Sending { lent, stop: Some(stop), patience });

        // Holds the writing half itself, so that it can go on without the
        // connection.
        let mut sending = Box::pin(async move {
            let Some(output) = &mut loan.output else {
                return;
            };
            let sent = {
                let delivering = Box::pin(output.deliver(&mut outgoing, gather));
                tokio::select! {
                    biased;
                    sent = sync::Timeout::within(timeout, delivering) => Some(sent.unwrap_or_else(|elapsed| Err(elapsed.into()))),
                    // Gone with the connection, it asks for nothing.
                    Ok(()) = stopped => None,
                }
            };
            loan.conclude(sent);

            // A body that broke off leaves the server waiting for the rest of
            // it, perhaps with the response half sent: the end of the
            // transport tells it that none will come. One the transport itself
            // refused needs no telling.
            if let Some(output) = loan.output.as_mut().filter(|output| output.failure.is_some() && !output.failed) {
                let _ = sync::Timeout::within(common::Linger::QUIET, output.writer.shutdown()).await;
            }
        });

        loop {
            // No deadline on this wait: the response is not owed until the
            // request has gone out, which has deadlines of its own.
            let arrived = tokio::select! {
                biased;
                () = &mut sending => return self.conclude(&mut answers).await,
                arrived = self.arrival() => arrived?,
            };
            if !arrived {
                return Err(Error::Closed);
            }

            // Nor on the response once it has begun, since the server may
            // wait for the rest of the request before it goes on with it. Once
            // the request is out it has as long as any other.
            let mut finished = false;
            let response = {
                let wait = self.limits.receive_timeout;
                let mut receiving = std::pin::pin!(self.receive_message());
                let early = tokio::select! {
                    biased;
                    response = &mut receiving => Some(response),
                    () = &mut sending => None,
                };
                finished |= early.is_none();
                match early {
                    Some(response) => Ok(response),
                    None => sync::Timeout::within(wait, receiving).await,
                }
            };
            // As in `Connection::receive`.
            self.closing = self.closing || response.is_err();
            let response = match response? {
                Err(Error::Closed) if finished => return Err(self.collect().err().unwrap_or(Error::Closed)),
                response => response?,
            };

            match (answers.take(response)?, finished) {
                (None, false) => {}
                (None, true) => return self.conclude(&mut answers).await,
                (Some(response), true) => {
                    self.unsent = self.collect().err();
                    return Ok(response);
                }
                (Some(response), false) => {
                    if self.closing && !matches!(response.status_code, Some(200..=299)) {
                        if let Some(sent) = &mut self.sent {
                            sent.stop();
                        }
                        sending.await;
                        let _ = self.collect();
                    } else {
                        tokio::spawn(sending);
                    }
                    return Ok(response);
                }
            }
        }
    }

    /// Takes the writing half back from a body that is done with it.
    ///
    /// # Errors
    ///
    /// What the send failed with. The connection carries no other message
    /// then, nor when the send was made to give up.
    fn collect(&mut self) -> Result<(), Error> {
        let Some((mut output, whole)) = self.sent.take().and_then(|sent| sent.lent.try_take_back()) else {
            return Ok(());
        };

        self.sending = !whole;
        let failure = output.failure.take();
        self.output = Some(output);
        failure.map_or(Ok(()), Err)
    }

    /// Takes the writing half back from a request that has been sent, or has
    /// failed to be, and receives up to the final response.
    ///
    /// A transport that takes no more may still hold what the server said
    /// before it closed. It has arrived by now if it ever will, so it is
    /// waited for no longer than [`common::Linger::QUIET`].
    ///
    /// # Errors
    ///
    /// The error the send failed with, when no response was there, and
    /// otherwise as [`H1Connection::request`].
    async fn conclude(&mut self, answers: &mut Answers) -> Result<Message, Error> {
        let Err(error) = self.collect() else {
            return self.answer(answers).await;
        };

        if self.output.as_ref().is_some_and(|output| output.failed)
            && let Ok(Ok(response)) = sync::Timeout::within(common::Linger::QUIET, Box::pin(self.answer(answers))).await
        {
            self.unsent = Some(error);
            return Ok(response);
        }
        Err(error)
    }

    /// Receives up to the final response, taking in the interim ones.
    async fn answer(&mut self, answers: &mut Answers) -> Result<Message, Error> {
        loop {
            let response = Connection::receive(self).await?;
            if let Some(response) = answers.take(response)? {
                return Ok(response);
            }
        }
    }

    /// Waits, without a deadline, until octets are there to be read, and says
    /// whether any are: not once the peer has closed. Nothing is lost when
    /// this is dropped.
    async fn arrival(&mut self) -> Result<bool, Error> {
        if !self.stashed.is_empty() {
            return Ok(true);
        }
        let patience = self.sent.as_ref().map(|sent| sent.patience.clone());
        let input = self.reclaim().await?;
        input.buffer.set_patience(patience);
        if !input.buffer.is_empty() {
            return Ok(true);
        }
        input.buffer.fill(&mut input.reader, 0.0).await
    }

    /// Whether the body of the last request is still being sent, though its
    /// response is here; [`H1Connection::settle`] waits for it.
    pub fn uploading(&self) -> bool {
        self.sent.is_some()
    }

    /// Waits until the last exchange is over as far as the connection is
    /// concerned: the response body has been read, or let go of, and what was
    /// left of the request body has been sent.
    ///
    /// Sending gives up once it serves nobody: when the server closes the
    /// connection or sends what nothing asked for, and when the response was
    /// let go of part way, after which nothing more can be read. Check
    /// [`Connection::reusable`] afterwards. Dropped part way, this may be
    /// called again.
    ///
    /// # Errors
    ///
    /// Why the request did not go out whole, when that was not this end's
    /// choice: the response is there, but the server may not have had all it
    /// was to answer. Not after a refusal that closes the connection, which
    /// [`H1Connection::request`] stops sending for, nor after the response was
    /// let go of.
    pub async fn settle(&mut self) -> Result<(), Error> {
        let readable = self.recover().await.is_ok() && !self.switched;

        let Some(sent) = &mut self.sent else {
            return self.unsent.take().map_or(Ok(()), Err);
        };
        let lent = sent.lent.clone();
        let ended = match readable {
            false => Some(Ok(())),
            true => tokio::select! {
                biased;
                () = lent.back() => None,
                arrived = self.arrival() => Some(match arrived {
                    Ok(true) => Err(Error::Protocol("the server sent more than the response".into())),
                    Ok(false) => Err(Error::Closed),
                    Err(error) => Err(error),
                }),
            },
        };

        let Some(ended) = ended else {
            return self.collect();
        };
        self.closing = true;
        if let Some(sent) = &mut self.sent {
            sent.stop();
        }
        lent.back().await;
        let collected = self.collect();
        // It may have gone out whole in the meantime after all.
        if self.sending { collected.and(ended) } else { Ok(()) }
    }

    /// Composes a message: everything [`H1Connection::send_message`] does
    /// before the head goes out. Returns what is left to write, or `None` when
    /// a final response to `Expect: 100-continue` has settled that nothing is.
    ///
    /// The connection counts as sending from here on, until whoever writes
    /// the rest has.
    async fn compose(&mut self, mut message: Message) -> Result<Option<(Outgoing, Composed)>, Error> {
        // A body still going out comes first.
        if self.sent.is_some() {
            let _ = self.settle().await;
        }

        // RFC 9112 §9.6: a client that sent or received `close` sends no
        // further request on the connection, and one whose last body was cut
        // off cannot have its answer told apart from what is left of it.
        if message.method.is_some() && self.role.is_client() && (self.closing || self.receiving || self.unasked()) {
            return Err(Error::Closed);
        }

        // RFC 9110 §7.8, §9.3.6: past a switch, the octets are the other
        // protocol's or the tunnel's. Past a message that was cut off, they
        // would be read as the rest of it.
        if self.switched || self.sending {
            return Err(Error::Closed);
        }

        if message.method.is_some() && self.pending.len() >= self.pipeline_depth() {
            let reason = format!("more than {} requests are awaiting a response", self.pipeline_depth());
            return Err(Error::Limit(reason));
        }

        // RFC 9110 §15.2: "A server MUST NOT send a 1xx response to an
        // HTTP/1.0 client", which would take it for the answer.
        if self.role.is_server() && message.is_informational() && self.pending.front().is_some_and(|exchange| exchange.version == Version::V1_0) {
            return Err(Error::Invalid("an HTTP/1.0 client is sent no interim response".into()));
        }

        // A body the handler let go of may already be known to be too long to
        // read past, and then the response says that the connection closes.
        if self.role.is_server() {
            self.take_back();
        }

        message = self.owed(message);
        self.request_finalizer.finalize_with(self.role, self.limits.content_codings, &mut message);
        self.response_finalizer.finalize(self.role, self.security.secure, &mut message);

        if message.is_request() {
            Routing::address(&mut message)?;
        }

        message.open_body().await?;
        message.compress_with(self.accepted(&message), &self.limits.encoder)?;

        let mut stream = message.take_stream(self.limits.stream_chunk_size)?;
        let mut body = match message.body.take().map(Body::into_inline) {
            Some(Ok(data)) => Some(data),
            Some(Err(_)) => return Err(Error::Protocol("a body read as it is sent was left unopened".into())),
            None => None,
        };

        let case = HeaderCase::from_version(message.version);
        let answering = self.answering(&message);
        let request_version = message.is_response().then(|| self.pending.front().map(|exchange| exchange.version)).flatten();

        // A stream that does not know its own length is held to the one the
        // message declares, so that it cannot deliver more or fewer octets
        // than the peer was told to read.
        if let (Some(reader), Some(declared)) = (&mut stream, common::Fields::content_length(&message.headers)?) {
            reader.hold_to(declared);
        }

        // An HTTP/1.0 request has no way to end a stream of unknown length
        // (RFC 9112 §6.3): the server could not tell where it ends. So it is
        // read into memory and measured instead — up to
        // [`H1Limits::max_message_body_size`], the most this end would take
        // in a body itself, so that a stream with no end cannot take all
        // memory.
        if OutboundFraming::unmeasured(&message, answering, stream.as_ref())?
            && !OutboundFraming::chunkable(&message, request_version)
            && message.is_request()
            && let Some(reader) = stream.take()
        {
            body = Some(reader.collect_within(self.limits.max_message_body_size).await?);
        }

        let length = match (&body, &stream) {
            (Some(body), _) => Some(body.len() as u64),
            (None, Some(reader)) => reader.length(),
            (None, None) => Some(0),
        };
        let carried = body.is_some() || stream.is_some();
        let framing = OutboundFraming::plan(&message, answering, request_version, stream.as_ref(), length, carried)?;

        // A body that goes nowhere is never read: a stream is dropped here
        // unopened past its first octet, so a file behind a HEAD is not read.
        if !framing.framed {
            stream = None;
            body = None;
        }

        // RFC 9931 §8: "proxy servers MUST close the underlying connection
        // when rejecting a CONNECT request without processing any further
        // requests on that connection". A client that did not wait for the
        // answer has already sent what it meant for the tunnel, and read on
        // that would be taken for its next request.
        let rejecting = answering == Some(Method::CONNECT) && !message.is_informational() && !message.opens_tunnel(answering);

        let last = self.receiving || self.broken || !Persistence::keep_alive(Some(&message.headers), Version::V1_1) || framing.delimiting || rejecting;
        self.closing = self.closing || last;
        let closing = self.closing;
        // RFC 9112 §9.6: `close` goes on the last response the connection
        // carries, since the client closes once it has read that one. Later
        // requests it pipelined, and that were received, are still answered.
        let announcing = closing && (last || !self.role.is_server() || self.pending.len() <= 1);
        // HTTP/1.0 closes after every message unless it says otherwise
        // (RFC 9112 §9.3), in either direction.
        let persisting = !closing && !message.is_informational() && (message.version == Version::V1_0 || request_version == Some(Version::V1_0));

        let inline = body.as_ref().is_some_and(|body| body.len() <= self.limits.inline_body_size as usize);
        let estimate = 64 + message.headers.len() * 40 + if inline { body.as_ref().map_or(0, Bytes::len) + 16 } else { 0 };

        let mut out = std::mem::take(&mut self.scratch);
        out.clear();
        out.reserve(estimate);

        // A 1xx is not the message the connection's fate rides on: the final
        // response after it says `close` or `keep-alive`, and a 101's own
        // `Connection` names the upgrade.
        let connection = match (announcing, persisting) {
            _ if message.is_informational() => None,
            (true, _) => Some("close"),
            (false, true) => Some("keep-alive"),
            (false, false) => None,
        };
        if let Err(error) = Self::write_head(&message, &framing, connection, case, &mut out) {
            self.scratch = out;
            return Err(error);
        }

        // A client that asked for `100 Continue` sends the head alone and
        // waits; see `H1Connection::with_expect_timeout`.
        let expecting = self.role.is_client()
            && self.expect_timeout > 0.0
            && message.is_request()
            && framing.framed
            && (body.as_ref().is_some_and(|body| !body.is_empty()) || stream.is_some())
            && self.pending.is_empty()
            && self.input.is_some()
            && Expectation::requested(Some(&message.headers), message.version);

        if expecting && let Some(method) = message.method {
            self.closing = true;
            self.sending = true;
            let written = self.write_flushed(&out).await;
            out.clear();
            if let Err(error) = written {
                self.scratch = out;
                return Err(error);
            }
            self.pending.push_back(Exchange::new(method, None, message.version));

            let go_on = match self.await_continue().await {
                Ok(go_on) => go_on,
                Err(error) => {
                    self.scratch = out;
                    return Err(error);
                }
            };

            if !go_on {
                // The content is never sent, so the server is left waiting
                // for octets that will not come: the connection cannot carry
                // another request.
                self.scratch = out;
                self.closing = true;
                return Ok(None);
            }

            self.closing = closing;
        }

        // What goes out after the head: `out` carries everything small
        // enough to copy, and a large body follows on its own, chunk framing
        // around it in `out` before it and in `tail` after it.
        let mut tail = BytesMut::new();
        let body = match (stream.is_some(), framing.chunked, body) {
            // A streamed body follows the head piece by piece, below.
            (true, _, _) => None,
            (false, true, body) => {
                let separate = match body.filter(|body| !body.is_empty()) {
                    Some(body) if !inline => {
                        Chunk::write_size(body.len() as u64, &mut out);
                        tail.extend_from_slice(b"\r\n");
                        Some(body)
                    }
                    Some(body) => {
                        Chunk::write(&body, &mut out);
                        None
                    }
                    None => None,
                };

                let end = if separate.is_some() { &mut tail } else { &mut out };
                end.extend_from_slice(b"0\r\n");
                if let Some(trailers) = &message.trailers
                    && let Err(error) = Field::write_all(trailers, case, end)
                {
                    self.scratch = out;
                    return Err(error);
                }
                end.extend_from_slice(b"\r\n");

                separate
            }
            (false, false, Some(body)) if inline => {
                out.extend_from_slice(&body);
                None
            }
            (false, false, body) => body,
        };

        let composed = Composed {
            method: message.method,
            version: message.version,
            informational: message.is_informational(),
            status_code: message.status_code,
            tunnel: message.is_response() && message.opens_tunnel(answering),
            expecting,
        };
        let trailers = message.trailers.take().filter(|_| framing.chunked && stream.is_some());

        self.sending = true;
        Ok(Some((Outgoing { out, body, tail, stream, chunked: framing.chunked, trailers, case }, composed)))
    }

    /// Whether a client holds octets that arrived with no request
    /// outstanding, and marks the connection for closing when it does.
    ///
    /// RFC 9112 §9.2: such octets are never a response, so a request sent now
    /// must not be answered with them, and the client "SHOULD close the
    /// connection, since message delimitation is now ambiguous, unless the
    /// data consists only of one or more CRLF", which are dropped here. Only
    /// what has already been read is looked at; [`H1Connection::quiet`] asks
    /// the transport too.
    pub fn unasked(&mut self) -> bool {
        let Some(input) = self.input.as_mut().filter(|_| self.pending.is_empty()) else {
            return false;
        };

        while input.buffer.as_slice().starts_with(b"\r\n") {
            input.buffer.consume(2);
        }

        let unasked = !input.buffer.is_empty();
        self.closing = self.closing || unasked;
        unasked
    }

    /// The response a server sends in place of `message`, which is the
    /// handler's answer.
    ///
    /// A request whose body failed as it streamed — past
    /// [`H1Limits::max_message_body_size`] or framed wrongly — is owed the
    /// status the server would have refused it with had the body been read
    /// in first: 413 or 400. A final response to that request is replaced
    /// with the bare status unless the handler already answered with an
    /// error status of its own (400 to 599), which is kept. Either way it
    /// says `Connection: close`, since the connection closes after it.
    /// Anything else, and a response the handler sent before the body
    /// failed, goes out as it is.
    pub fn owed(&mut self, message: Message) -> Message {
        let answers = self.role.is_server() && message.is_response() && !message.is_informational();
        let failed = match &self.streamed {
            Some(StreamedRequest { ahead: 0, owed }) if answers => owed.get().copied(),
            _ => None,
        };

        let Some(status) = failed else {
            return message;
        };

        self.closing = true;
        match message.status_code.is_some_and(|code| (400..600).contains(&code)) {
            true => message,
            false => Message::response(status, self.version),
        }
    }

    /// Writes the head of `message`: its start line and fields, the framing
    /// fields `framing` adds, `Connection: connection` unless the message's
    /// own `Connection` already lists that option, and the blank line.
    ///
    /// The option is added beside whatever else the message lists: a
    /// handler that set `Connection: upgrade` on a response the connection
    /// closes after still has `close` announced, as RFC 9112 §9.6 asks
    /// (RFC 9110 §7.6.1 reads every `Connection` line as one list).
    ///
    /// # Errors
    ///
    /// As [`StartLine::write`] and [`Field::write`].
    pub fn write_head(message: &Message, framing: &OutboundFraming, connection: Option<&str>, case: HeaderCase, out: &mut BytesMut) -> Result<(), Error> {
        StartLine::write(message, out)?;
        out.extend_from_slice(b"\r\n");
        Field::write_all(&message.headers, case, out)?;

        if let Some(length) = framing.content_length {
            Field::write_content_length(length, case, out);
        }
        if framing.chunking {
            Field::write("transfer-encoding", "chunked", case, out)?;
        }
        if let Some(connection) = connection
            && !Persistence::lists(&message.headers, connection)
        {
            Field::write("connection", connection, case, out)?;
        }

        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// Reads one whole message: its head, then the checks that decide whether
    /// and how its body is read, then the body. The three steps are private
    /// and run only in this order, once each, since a step skipped or
    /// repeated would read a body as the next message.
    ///
    /// A server answers a request it refuses before reporting the failure,
    /// since a client that sent something malformed is owed an explanation:
    /// the status [`StartLine::error_status`] picks for a request line it
    /// cannot parse, 400 for a field section, target or `Host` it cannot use
    /// (RFC 9112 §3.2), 431 for a head past its ceilings, 501 for a transfer
    /// coding it does not implement (RFC 9112 §6.1), 413 for content past
    /// [`H1Limits::max_message_body_size`] — before any `100 Continue`
    /// invites it — and 417 for an expectation it cannot meet. Each step says
    /// which in the [`Refused`] it fails with. It does so only when no
    /// earlier request is still awaiting its answer, since anything sent then
    /// would be read as that answer.
    ///
    /// Whatever the failure, the connection is marked for closing: what is
    /// left in the buffer may be part of the message that failed, and reading
    /// it as the start of the next one is how one stream is read as two.
    ///
    /// # Errors
    ///
    /// The error of the step that failed.
    pub async fn receive_message(&mut self) -> Result<Message, Error> {
        if let Some(stashed) = self.stashed.pop_front() {
            return Ok(stashed);
        }

        self.receive_from_wire().await
    }

    /// [`H1Connection::receive_message`], reading the next message off the
    /// wire whatever has been stashed for the next receive.
    ///
    /// Dropped before the message has begun, this loses nothing and may be
    /// called again. Dropped part way through one, it leaves the connection
    /// fit only to be closed, and every later receive fails with
    /// [`Error::Closed`]: what is left of the message must not be read as the
    /// next.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::receive_message`].
    pub async fn receive_from_wire(&mut self) -> Result<Message, Error> {
        if self.receiving {
            self.closing = true;
            self.broken = true;
        }

        let received = async {
            let mut head = self.read_head().await?;
            let (length, budget) = self.admit(&mut head).await?;
            self.attach_body(&mut head.message, length, budget).await?;
            Ok::<Message, Refused>(head.message)
        }
        .await;
        self.receiving = false;

        let refused = match received {
            Ok(message) => return Ok(message),
            Err(refused) => refused,
        };

        self.closing = true;
        self.refused = self.refused || refused.status.is_some();
        if let Some(status) = refused.status.filter(|_| self.role.is_server() && self.pending.is_empty()) {
            let _ = Box::pin(self.reject(status)).await;
        }

        Err(refused.error)
    }

    /// Reads the head of the next message: its start line and its field
    /// section.
    ///
    /// A client takes each response as the answer to the oldest request still
    /// outstanding, a 1xx other than 101 leaving that request outstanding for
    /// the final response — RFC 9112 §9.3 — and the head says which method
    /// asked. A response with no request outstanding is refused, and so is a
    /// response sent to a server or a request sent to a client.
    ///
    /// Whatever the failure, the connection is marked for closing, as
    /// [`H1Connection::receive_message`] explains.
    ///
    /// Private on purpose: the three steps only make sense in order, run
    /// once each per message, as [`H1Connection::receive_message`] runs
    /// them. Called alone, a second `read_head` would read a body that was
    /// never framed as the next request — the desync request smuggling is
    /// made of — and `attach_body` without `admit` would skip the `Host`,
    /// size and expectation checks.
    ///
    /// # Errors
    ///
    /// Fails with the status [`StartLine::error_status`] picks for a start
    /// line [`StartLine::parse_bytes`] refuses, 400 for a response sent to a
    /// server, and as [`Refused::of`] with 431 for a field section
    /// [`H1Input::header_block`] refuses. [`Error::Closed`] when the peer is
    /// done, and the other failures, are owed no answer.
    async fn read_head(&mut self) -> Result<InboundHead, Refused> {
        let read = async {
            let max = self.limits.max_start_line_size as usize;
            let timeout = self.limits.read_timeout;
            let server = self.role.is_server();
            let input = self.reclaim().await?;

            // RFC 9112 §3: a request line longer than this end will parse is
            // answered with 414 (URI Too Long) — the request-target is what
            // makes a request line long — and a malformed one with 400.
            let refuse = |error: Error| Refused::of(error, 414);
            let mut length = Line::end(&mut input.buffer, &mut input.reader, max, timeout).await.map_err(refuse)?;

            // RFC 9112 §2.2: a server reading a request line ignores at least
            // one empty line before it, which is what an older client leaves
            // behind after a body. Exactly one, so a peer cannot spend the
            // connection sending them.
            if length == 0 && server {
                input.buffer.consume(2);
                length = Line::end(&mut input.buffer, &mut input.reader, max, timeout).await.map_err(refuse)?;
            }

            let line = &input.buffer.as_slice()[..length];
            let parsed = StartLine::parse_bytes(line).map_err(|error| Refused::new(error, StartLine::error_status_bytes(line)));
            input.buffer.consume(length + 2);
            self.receiving = true;
            let mut message = parsed?;

            if server && !message.is_request() {
                return Err(Refused::new(Error::Protocol("a server was sent a response".into()), 400));
            }

            if !server && message.is_request() {
                return Err(Error::Protocol("a client was sent a request".into()).into());
            }

            // RFC 9112 §9.3: a response answers the oldest request that has
            // not had its final response yet, so a 1xx leaves that request
            // where it is. A 101 is final for this protocol, which ends here.
            let answering = match message.is_response() {
                true => {
                    let Some(exchange) = self.pending.front().copied() else {
                        return Err(Error::Protocol("a response arrived with no request outstanding".into()).into());
                    };

                    if !message.is_informational() || message.status_code == Some(101) {
                        self.pending.pop_front();
                    }

                    Some(exchange.method)
                }
                false => None,
            };

            let limits = self.limits;
            let (headers, block) = self.reclaim().await?.header_block(&limits).await.map_err(|error| Refused::of(error, 431))?;

            message.headers = headers;
            message.stamp(self.id.clone(), self.client, self.security.clone());

            self.closing = self.closing || !Persistence::keep_alive(Some(&message.headers), message.version);

            // RFC 9110 §15.2.2 and §9.3.6: what follows a 101 or a 2xx to
            // CONNECT is the other protocol's, or the tunnel's, and is never
            // read as the next response.
            if message.status_code == Some(101) || message.opens_tunnel(answering) {
                self.switched = true;
            }

            // The start line and its CRLF, then the field block through the
            // blank line that ends it.
            let size = length as u64 + 2 + block as u64;
            Ok(InboundHead { message, answering, size })
        }
        .await;

        self.closing = self.closing || read.is_err();
        read
    }

    /// Works out how the body after `head` is framed, and — on a server —
    /// whether the request is one this end will take in.
    ///
    /// A server settles the request's routing ([`Routing::settle`]), refuses
    /// content past [`H1Limits::max_message_body_size`] and an expectation it
    /// cannot meet. A `100-continue` expectation is not answered here but
    /// when the body is first read (see [`Exchange::answer`]), so that
    /// `100 Continue` invites only content that will be read (RFC 9110
    /// §10.1.1). Returns the framing and how much of
    /// [`Limits::max_message_size`] is left for the body and its trailers.
    ///
    /// Whatever the failure, the connection is marked for closing, as
    /// [`H1Connection::receive_message`] explains.
    ///
    /// Private on purpose: the three steps only make sense in order, run
    /// once each per message, as [`H1Connection::receive_message`] runs
    /// them. Called alone, a second `read_head` would read a body that was
    /// never framed as the next request — the desync request smuggling is
    /// made of — and `attach_body` without `admit` would skip the `Host`,
    /// size and expectation checks.
    ///
    /// # Errors
    ///
    /// Fails with 431 for a head past [`Limits::max_message_size`], 400 for
    /// routing [`Routing::settle`] refuses or framing [`BodyLength::of`]
    /// refuses, 501 for a transfer coding other than `chunked` alone, 413 and
    /// 417 as above, and with [`Error::Limit`] and no status when more than
    /// [`H1Connection::pipeline_depth`] requests are already waiting.
    ///
    /// [`Exchange::answer`]: crate::api::server::Exchange::answer
    async fn admit(&mut self, head: &mut InboundHead) -> Result<(BodyLength, u64), Refused> {
        let admitted = async {
            let server = self.role.is_server();
            let message = &mut head.message;

            let limit = self.limits.max_message_size;
            let Some(budget) = limit.checked_sub(head.size) else {
                return Err(Refused::new(Error::Limit(format!("message head of {} octets exceeds {limit}", head.size)), 431));
            };

            if server {
                Routing::settle(message).map_err(|error| Refused::new(error, 400))?;
            }

            let length = BodyLength::of(message, head.answering).map_err(|error| Refused::new(error, 400))?;

            // BodyLength::of only needs chunked to come last to find the end;
            // whatever came before it would be handed on still applied, with
            // nothing saying so. RFC 9112 §6.1 answers that with 501.
            let encoded = message.headers.contains("transfer-encoding");
            if encoded && length != BodyLength::None && !BodyLength::understood(&message.headers) {
                return Err(Refused::new(Error::Protocol("Transfer-Encoding names a coding other than chunked alone".into()), 501));
            }

            // RFC 9112 §6.3: a response that runs until the connection closes
            // leaves nothing behind it to read.
            if length == BodyLength::Close {
                self.closing = true;
            }

            if !server {
                return Ok((length, budget));
            }

            let ceiling = self.limits.max_message_body_size.min(budget);
            if let BodyLength::Fixed(size) = length
                && size > ceiling
            {
                return Err(Refused::new(Error::Limit(format!("body of {size} octets exceeds {ceiling}")), 413));
            }

            if Expectation::unmet(Some(&message.headers), message.version) {
                return Err(Refused::new(Error::Protocol("the request carries an expectation this server cannot meet".into()), Expectation::FAILED));
            }

            if self.pending.len() >= self.pipeline_depth() {
                let reason = format!("more than {} requests are awaiting an answer", self.pipeline_depth());
                return Err(Error::Limit(reason).into());
            }

            // RFC 9110 §10.1.1: a 100-continue expectation is answered with
            // the interim status only once the content is going to be read.
            // That is not known here: the handler may answer without reading
            // it. The body is left to stream (see `attach_body`), and the
            // server's exchange sends `100 Continue` when the handler first
            // reads it — or a final response in its place, which the client
            // takes as permission not to send it at all.

            Ok((length, budget))
        }
        .await;

        self.closing = self.closing || admitted.is_err();
        admitted
    }

    /// Gives `message` the body framed as `length`, spending no more than
    /// `budget` octets on it and its trailers, and so finishes taking the
    /// message in.
    ///
    /// A body small enough to hold, or already here in full, is read now and
    /// handed over whole; anything else is read a piece at a time, by a task
    /// of its own, as whoever receives the message reads it. A server then
    /// records the request as awaiting its answer — only now, so that a
    /// request refused on the way is answered by the refusal itself.
    ///
    /// A request body arrives as it was sent, `Content-Encoding` and all: a
    /// server does not decode what any client can send it, since a few
    /// kilobytes of coded content can decode into gigabytes. A handler that
    /// wants the decoded body calls [`Message::decompress`] with a ceiling of
    /// its choosing. A response body, which only arrives because this end
    /// asked for it, is decoded up to
    /// [`H1Limits::max_decompressed_body_size`].
    ///
    /// Whatever the failure, the connection is marked for closing, as
    /// [`H1Connection::receive_message`] explains.
    ///
    /// Private on purpose: the three steps only make sense in order, run
    /// once each per message, as [`H1Connection::receive_message`] runs
    /// them. Called alone, a second `read_head` would read a body that was
    /// never framed as the next request — the desync request smuggling is
    /// made of — and `attach_body` without `admit` would skip the `Host`,
    /// size and expectation checks.
    ///
    /// # Errors
    ///
    /// Fails as [`Refused::of`] with 413 for a body read whole that
    /// [`H1Input::whole`] refuses, with [`Error::Closed`] when the transport
    /// is gone, and as [`Message::decompress_in_pieces`]. A body read a piece
    /// at a time fails as it is read instead.
    async fn attach_body(&mut self, message: &mut Message, length: BodyLength, budget: u64) -> Result<(), Refused> {
        let attached = async {
            let mut budget = budget;
            let limits = self.limits;
            // A client waiting for `100 Continue` sends nothing until it is
            // told to, so its body cannot be read in before the handler is
            // asked; it streams, and asking for it is what sends the 100.
            let expecting = self.role.is_server() && Expectation::requested(Some(&message.headers), message.version);
            // The server may send the rest only once it has the rest of the
            // request, which may itself depend on the head of the response: so
            // that is handed over without waiting, and nothing is held to a
            // rate.
            let answering_early = self.role.is_client() && self.sent.is_some();
            let whole = match length {
                BodyLength::None => true,
                BodyLength::Fixed(size) => {
                    (size <= limits.inline_body_size && !expecting && !answering_early)
                        || self.input.as_ref().is_some_and(|input| input.buffer.len() as u64 >= size)
                }
                BodyLength::Chunked => match self.input.as_mut() {
                    Some(input) => input.arrived_whole(limits.inline_body_size).await,
                    None => false,
                },
                BodyLength::Close => false,
            };

            if whole {
                let input = self.input.as_mut().ok_or(Error::Closed)?;
                let (body, trailers) = input.whole(length, &mut budget, &limits).await.map_err(|error| Refused::of(error, 413))?;
                message.body = body.map(Body::Data);
                message.trailers = trailers;
                input.buffer.reclaim(limits.idle_capacity as usize);
            } else {
                let mut input = self.input.take().ok_or(Error::Closed)?;
                let declared = match length {
                    BodyLength::Fixed(size) => Some(size),
                    _ => None,
                };

                let (feed, mut body) = BodyFeed::channel(crate::types::StreamID(0), self.signal.clone(), declared);
                if !answering_early {
                    body.pace(Pace::new(limits.min_body_rate, limits.body_rate_grace));
                }
                let signal = self.signal.clone();
                let lent = self.lent.clone();

                // The status is recorded before the reader is told, so a
                // handler that answers once its read fails is answered with
                // it; see `H1Connection::owed`.
                let owed = Arc::new(std::sync::OnceLock::new());
                if self.role.is_server() {
                    self.streamed = Some(StreamedRequest { ahead: self.pending.len(), owed: owed.clone() });
                }

                tokio::spawn(async move {
                    let usable = match input.feed(&feed, signal, length, budget, limits).await {
                        Ok(usable) => usable,
                        Err(error) => {
                            // A server cut off in the middle of the request
                            // closes in the middle of the response: the reason
                            // is this end's.
                            let error = match error {
                                Error::Closed => input.buffer.failure().unwrap_or(Error::Closed),
                                error => error,
                            };
                            if let Some(status) = Refused::status(&error, 413) {
                                let _ = owed.set(status);
                            }
                            feed.fail(error);
                            false
                        }
                    };
                    drop(feed);
                    input.buffer.reclaim(limits.idle_capacity as usize);
                    lent.give_back(input, usable);
                });

                message.body = Some(Body::Stream(crate::types::BodyStream::incoming(body)));
            }

            if let Some(exchange) = self.role.is_server().then(|| Exchange::of(message)).flatten() {
                self.pending.push_back(exchange);
            }

            // A coded body still arriving is decoded as it is read, held to
            // the ceiling on what it may decode to; the connection holds it
            // to the ceiling on what it may arrive as.
            // Not at all when the connection negotiates no codings
            // (Limits::content_codings): the body is handed over as sent.
            if limits.content_codings {
                message.decode_received(self.role, limits.max_decompressed_body_size, limits.stream_chunk_size)?;
            }

            Ok(())
        }
        .await;

        self.closing = self.closing || attached.is_err();
        attached
    }

    /// Reads a field section on its own, such as a trailer section.
    ///
    /// # Errors
    ///
    /// As [`H1Input::header_block`].
    pub async fn receive_headers(&mut self) -> Result<Headers, Error> {
        let limits = self.limits;
        Ok(self.reclaim().await?.header_block(&limits).await?.0)
    }
}

impl<T> Connection for H1Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn version(&self) -> Version {
        self.version
    }

    fn role(&self) -> Role {
        self.role
    }

    fn id(&self) -> ConnectionID {
        self.id.clone()
    }

    fn reusable(&self) -> bool {
        !self.closing && !self.broken && !self.receiving && !self.sending && !self.switched && self.output.is_some()
    }

    fn security(&self) -> Security {
        self.security.clone()
    }

    fn client(&self) -> Option<std::net::SocketAddr> {
        self.client
    }

    async fn send(&mut self, message: Message) -> Result<(), Error> {
        let timeout = self.limits.send_timeout;
        let sending = std::pin::pin!(self.send_message(message));
        sync::Timeout::within(timeout, sending).await?
    }

    async fn receive(&mut self) -> Result<Message, Error> {
        let timeout = self.limits.receive_timeout;
        let received = {
            let receiving = std::pin::pin!(self.receive_message());
            sync::Timeout::within(timeout, receiving).await
        };

        // A message the deadline cut off leaves the buffer partway through
        // it, which is no place to start reading the next one.
        if received.is_err() {
            self.closing = true;
        }

        received?
    }

    async fn close(&mut self) {
        // A TLS transport owes the peer a `close_notify`, which waits for
        // room in the socket: a peer that reads nothing would hold it, and
        // whatever waits for this to finish, for as long as it liked.
        let timeout = self.limits.write_timeout;
        let closing = async {
            if let Some(sent) = &mut self.sent {
                sent.stop();
                let lent = sent.lent.clone();
                lent.back().await;
                let _ = self.collect();
            }
            if let Some(output) = &mut self.output {
                let _ = output.writer.flush().await;
                let _ = output.writer.shutdown().await;
            }
        };
        let closed = sync::Timeout::within(timeout, closing).await;

        // A connection that has switched is the other protocol's to close,
        // and a peer that took nothing for that long will not be told more.
        if closed.is_ok() && !self.switched {
            // Boxed: lingering reads into room of its own.
            Box::pin(self.linger()).await;
        }
    }
}
