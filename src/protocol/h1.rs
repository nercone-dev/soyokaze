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

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::helpers::compression::Compression;
use crate::helpers::scan;
use crate::helpers::text::Text;
use crate::models::{Body, ConnectionID, HeaderCase, Headers, Limits, Message, Method, Role, Version};
use crate::tls::Security;
use crate::protocol::base::Connection;
use crate::protocol::common::{self, Buffer, Error};
use crate::helpers::sync;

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
    /// Only a client decodes what it receives; a server hands a request body
    /// over still coded, and a handler that decodes it chooses its own ceiling.
    pub max_decompressed_body_size: u64,
    /// In bytes, the request/status line ceiling.
    pub max_startline_size: u32,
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
            max_startline_size: limits.max_startline_size,
            max_headers_size: limits.max_headers_size,
            max_header_count: limits.max_header_count,
            max_chunk_header_size: limits.max_chunk_header_size,
            inline_body_size: limits.inline_body_size,
            max_concurrent_streams: limits.max_concurrent_streams,
            read_chunk_size: limits.read_chunk_size,
            idle_capacity: limits.idle_capacity,
            read_timeout: limits.read_timeout,
            write_timeout: limits.write_timeout,
            receive_timeout: limits.receive_timeout,
            send_timeout: limits.send_timeout,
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
            if let Some(offset) = scan::find(&buffer.as_slice()[searched..], b'\n') {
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
            if searched > max {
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
    /// Whether the connection survives this message.
    ///
    /// A `close` token in `Connection` ends it whatever the version says.
    /// Otherwise HTTP/1.0 needs an explicit `keep-alive` to stay up, and every
    /// later version stays up by default.
    pub fn keep_alive(headers: Option<&Headers>, version: Version) -> bool {
        let mut close = false;
        let mut keep = false;

        if let Some(headers) = headers {
            for value in headers.get_all("connection") {
                for token in value.split(',') {
                    let token = token.trim();

                    if token.eq_ignore_ascii_case("close") {
                        close = true;
                    } else if token.eq_ignore_ascii_case("keep-alive") {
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
                .get_all("expect")
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case(Self::CONTINUE))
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
            headers
                .get_all("expect")
                .flat_map(|value| value.split(','))
                .map(str::trim)
                .any(|token| !token.is_empty() && !token.eq_ignore_ascii_case(Self::CONTINUE))
        })
    }
}

/// The start line: a request line or a status line.
///
/// [`StartLine::parse`] tells the two apart by the leading `HTTP/`, since that
/// is the only thing distinguishing them before any field is read.
pub struct StartLine;

impl StartLine {
    /// The status codes a status line may carry.
    ///
    /// RFC 9110 §15: every valid status code is within 100 to 599 inclusive.
    /// Three digits alone would admit 000 to 099 and 600 to 999, which no
    /// recipient knows how to frame or classify.
    pub const STATUS_CODES: std::ops::RangeInclusive<u16> = 100..=599;

    /// Appends the start line, without its terminating CRLF.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Version`] for a message that is not HTTP/1.x, and
    /// [`Error::Protocol`] for one that is neither a request nor a response,
    /// whose status code is outside [`StartLine::STATUS_CODES`], or whose
    /// target [`URL::is_target`] refuses — a target carrying a space
    /// or a CRLF would otherwise write a second request line, which is what
    /// request smuggling is built out of.
    ///
    /// [`URL::is_target`]: crate::models::URL::is_target
    pub fn write(message: &Message, out: &mut BytesMut) -> Result<(), Error> {
        if message.version.major() != 1 {
            return Err(Error::Version(format!("{} has no start line", message.version)));
        }

        let version = message.version.as_str();

        if let Some(method) = message.method {
            let method = method.as_str();
            let target = message.target.as_deref().unwrap_or("/");

            if !crate::models::URL::is_target(target) {
                return Err(Error::Protocol(format!("request target {target:?} is malformed")));
            }

            let start = out.len();
            out.resize(start + method.len() + target.len() + version.len() + 2, 0);

            let line = &mut out[start..];
            scan::copy(line, method.as_bytes());
            line[method.len()] = b' ';
            scan::copy(&mut line[method.len() + 1..], target.as_bytes());
            line[method.len() + target.len() + 1] = b' ';
            scan::copy(&mut line[method.len() + target.len() + 2..], version.as_bytes());

            return Ok(());
        }

        if let Some(status_code) = message.status_code {
            let reason = crate::responses::Status::reason(status_code);
            let digits = [
                b'0' + (status_code / 100 % 10) as u8,
                b'0' + (status_code / 10 % 10) as u8,
                b'0' + (status_code % 10) as u8,
            ];

            if !Self::STATUS_CODES.contains(&status_code) {
                return Err(Error::Protocol(format!("status code {status_code} is outside 100 to 599")));
            }

            let start = out.len();
            out.resize(start + version.len() + reason.len() + 5, 0);

            let line = &mut out[start..];
            scan::copy(line, version.as_bytes());
            line[version.len()] = b' ';
            line[version.len() + 1..version.len() + 4].copy_from_slice(&digits);
            line[version.len() + 4] = b' ';
            scan::copy(&mut line[version.len() + 5..], reason.as_bytes());

            return Ok(());
        }

        Err(Error::Protocol("message is neither a request nor a response".into()))
    }

    /// [`StartLine::write`], returning the line on its own.
    ///
    /// # Errors
    ///
    /// As [`StartLine::write`].
    pub fn encode(message: &Message) -> Result<String, Error> {
        let mut out = BytesMut::new();
        Self::write(message, &mut out)?;
        Ok(String::from_utf8(out.to_vec()).unwrap_or_default())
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
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a malformed line — a missing field, a
    /// status code that is not three digits or is outside
    /// [`StartLine::STATUS_CODES`], a control octet other than a tab
    /// in the reason phrase, an unrecognised method, or a request target that
    /// is empty, is not UTF-8, or carries a space or a control octet — and
    /// [`Error::Version`] for a version that is not HTTP/1.x.
    pub fn parse_bytes(line: &[u8]) -> Result<Message, Error> {
        if line.starts_with(b"HTTP/") {
            let Some(first) = scan::find(line, b' ') else {
                return Err(Error::Protocol("status line has no status code".into()));
            };

            let (version, rest) = Self::split(line, first);
            let (status_code, reason) = match scan::find(rest, b' ') {
                Some(second) => Self::split(rest, second),
                None => return Err(Error::Protocol("status line has no reason phrase".into())),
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

        let Some(first) = scan::find(line, b' ') else {
            return Err(Error::Protocol("request line has no target".into()));
        };

        let (method, rest) = Self::split(line, first);
        let (target, version) = match scan::find(rest, b' ') {
            Some(second) => Self::split(rest, second),
            None => return Err(Error::Protocol("request line has no version".into())),
        };

        let Some(method) = std::str::from_utf8(method).ok().and_then(|method| method.parse::<Method>().ok()) else {
            return Err(Error::Protocol(format!("method {:?} is not recognised", String::from_utf8_lossy(method))));
        };

        let target = match std::str::from_utf8(target) {
            Ok(text) if Octets::is_target(text) => text,
            _ => return Err(Error::Protocol(format!("request target {:?} is malformed", String::from_utf8_lossy(target)))),
        };

        Ok(Message::request(method, target, Self::version_bytes(version)?))
    }

    /// The status a server should answer a request line it could not parse
    /// with.
    ///
    /// 501 for a method that is not recognised, 505 for a version that is not
    /// HTTP/1.x, and 400 for everything else — so the client is told which part
    /// it got wrong rather than just that something was.
    #[inline]
    pub fn error_status(line: &str) -> u16 {
        Self::error_status_bytes(line.as_bytes())
    }

    /// [`StartLine::error_status`] over raw octets.
    pub fn error_status_bytes(line: &[u8]) -> u16 {
        let Some(first) = scan::find(line, b' ') else {
            return 400;
        };

        let (method, rest) = Self::split(line, first);
        let (target, version) = match scan::find(rest, b' ') {
            Some(second) => Self::split(rest, second),
            None => return 400,
        };

        if !matches!(std::str::from_utf8(method), Ok(method) if method.parse::<Method>().is_ok()) {
            return 501;
        }

        if !matches!(std::str::from_utf8(target), Ok(target) if Octets::is_target(target)) {
            return 400;
        }

        if Self::version_bytes(version).is_err() {
            return 505;
        }

        400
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
    /// # Errors
    ///
    /// Returns [`Error::Version`] for anything that is not `HTTP/1.0` or
    /// `HTTP/1.1`.
    pub fn version_bytes(text: &[u8]) -> Result<Version, Error> {
        match text {
            b"HTTP/1.0" => Ok(Version::V1_0),
            b"HTTP/1.1" => Ok(Version::V1_1),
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
/// [`Octets::TABLE`] is read a lane at a time by [`scan::all_in_class`], so a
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

    /// The or of [`Octets::TOKEN`], [`Octets::FIELD`] and [`Octets::TARGET`] for
    /// each octet.
    pub const TABLE: &'static [u8; 256] = &{
        let mut octets = [0u8; 256];
        let mut value = 0usize;

        while value < 256 {
            let byte = value as u8;

            let token = byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                );

            let field = byte == b'\t' || (byte >= 0x20 && byte != 0x7f);
            let target = byte > 0x20 && byte != 0x7f;

            octets[value] = (token as u8) | (field as u8) << 1 | (target as u8) << 2;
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
        !text.is_empty() && scan::all_in_class(text, Self::TABLE, Self::TOKEN)
    }

    /// [`Octets::is_target`] over raw octets.
    ///
    /// The class is a contiguous range, so it is answered by
    /// [`scan::all_visible`] rather than by [`Octets::TABLE`] — the same
    /// answer the [`Octets::TARGET`] bit gives for one octet, without a lookup
    /// per octet, and the same one [`URL::is_target`] gives for decoded text.
    ///
    /// [`URL::is_target`]: crate::models::URL::is_target
    #[inline]
    pub fn is_target_bytes(text: &[u8]) -> bool {
        !text.is_empty() && scan::all_visible(text)
    }

    /// [`Octets::is_reason`] over raw octets.
    #[inline]
    pub fn is_reason_bytes(text: &[u8]) -> bool {
        scan::all_in_class(text, Self::TABLE, Self::FIELD)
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

/// The authority of a URI: a host and, where there is one, a port.
///
/// RFC 3986 §3.2 is the grammar. It is what a `Host` field carries and what
/// an authority-form or absolute-form request target names, and all three are
/// read the same way so that none of them can be taken for another host by a
/// laxer reader further along.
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

    /// Whether a request with `method` may carry a target in this form.
    ///
    /// RFC 9112 §3.2.3 and §3.2.4: the authority form is only for `CONNECT`
    /// and the asterisk form only for `OPTIONS`; and RFC 9110 §9.3.6:
    /// `CONNECT` takes nothing but the authority form.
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
    /// The target must be in a form its method allows, and when it is in the
    /// absolute form its authority replaces whatever `Host` said (RFC 9112
    /// §3.2.2), so the rest of the server reads one host whichever it looks
    /// at.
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

        let authority = match form {
            TargetForm::Absolute => TargetForm::authority(target),
            _ => None,
        };

        let headers = message.headers.get_or_insert_with(Headers::new);

        {
            let mut hosts = headers.get_all("host");

            match (hosts.next(), hosts.next()) {
                (Some(_), Some(_)) => return Err(Error::Protocol("request carries more than one Host".into())),
                (None, _) if message.version != Version::V1_0 => return Err(Error::Protocol("an HTTP/1.1 request carries no Host".into())),
                (Some(host), None) if !host.is_empty() && Authority::split(host).is_none() => {
                    return Err(Error::Protocol(format!("Host {host:?} is not an authority")));
                }
                _ => {}
            }
        }

        if let Some(authority) = authority {
            headers.insert("host", authority);
        }

        Ok(())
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
    pub fn write_hexadecimal(value: u64, out: &mut Vec<u8>) {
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
    /// Whether the value is ASCII, so it need not be validated again.
    pub ascii: bool,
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
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the name is not a token or the value
    /// carries a control octet — either of which would let the field break out
    /// of its line and inject another.
    pub fn write(name: &str, value: &str, case: HeaderCase, out: &mut BytesMut) -> Result<(), Error> {
        if !Octets::is_token(name) {
            return Err(Error::Protocol(format!("field name {name:?} is not a token")));
        }

        if !scan::is_field_value(value.as_bytes()) {
            return Err(Error::Protocol(format!("field value of {name:?} contains a control character")));
        }

        let start = out.len();
        let line = name.len() + value.len() + 4;
        out.resize(start + line, 0);

        let (head, tail) = out[start..].split_at_mut(name.len());
        scan::copy(head, name.as_bytes());
        case.apply_in_place(head);

        tail[0] = b':';
        tail[1] = b' ';
        scan::copy(&mut tail[2..], value.as_bytes());
        tail[value.len() + 2] = b'\r';
        tail[value.len() + 3] = b'\n';

        Ok(())
    }

    /// [`Field::write`], returning the line on its own.
    ///
    /// # Errors
    ///
    /// As [`Field::write`].
    pub fn encode(name: &str, value: &str, case: HeaderCase) -> Result<String, Error> {
        let mut out = BytesMut::new();
        Self::write(name, value, case, &mut out)?;
        Ok(String::from_utf8(out.to_vec()).unwrap_or_default())
    }

    /// Appends a whole field section, without the blank line that ends it.
    ///
    /// # Errors
    ///
    /// As [`Field::write`]. The buffer may hold a partial section when this
    /// fails.
    pub fn write_all(headers: &Headers, case: HeaderCase, out: &mut BytesMut) -> Result<(), Error> {
        out.reserve(Self::size(headers) as usize);

        for (name, value) in headers.iter() {
            Self::write(name, value, case, out)?;
        }
        Ok(())
    }

    /// [`Field::write_all`], returning the section on its own.
    ///
    /// # Errors
    ///
    /// As [`Field::write`].
    pub fn encode_all(headers: &Headers, case: HeaderCase) -> Result<String, Error> {
        let mut out = BytesMut::new();
        Self::write_all(headers, case, &mut out)?;
        Ok(String::from_utf8(out.to_vec()).unwrap_or_default())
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

        let start = out.len();
        let written = digits.len() - index;
        out.resize(start + name.len() + written + 4, 0);

        let line = &mut out[start..];
        scan::copy(line, name.as_bytes());
        line[name.len()] = b':';
        line[name.len() + 1] = b' ';
        scan::copy(&mut line[name.len() + 2..], &digits[index..]);
        line[name.len() + written + 2] = b'\r';
        line[name.len() + written + 3] = b'\n';
    }

    /// How many octets a field section will take on the wire, terminators
    /// included.
    pub fn size(headers: &Headers) -> u64 {
        headers.iter().map(|(name, value)| (name.len() + value.len() + 4) as u64).sum()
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
        let Some(at) = scan::find(line, b':') else {
            return Err(Error::Protocol(format!("field line {:?} has no colon", String::from_utf8_lossy(line))));
        };

        if at == 0 {
            return Err(Error::Protocol("field line has an empty name".into()));
        }

        if !scan::all_in_class(&line[..at], Octets::TABLE, Octets::TOKEN) {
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

        let class = scan::classify_field_value(&rest[start..end]);
        if class & scan::VALUE_CONTROL != 0 {
            return Err(Error::Protocol(format!(
                "field value of {:?} contains a control character",
                String::from_utf8_lossy(&line[..colon])
            )));
        }

        let value = colon + 1;
        Ok(FieldSpans { name: 0..colon, value: value + start..value + end, ascii: class & scan::VALUE_OBS_TEXT == 0 })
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

    /// [`Field::parse`] over raw octets, decoding straight into [`Text`].
    ///
    /// # Errors
    ///
    /// As [`Field::spans`].
    pub fn parse_bytes(line: &[u8]) -> Result<(Text, Text), Error> {
        let spans = Self::spans(line)?;

        // SAFETY: `Field::spans` has already established that the name is a
        // token, and so ASCII, and that the value carries no octet at or above
        // 0x80 wherever it reports `ascii`.
        let name = unsafe { Text::from_verified_ascii_lowercase(&line[spans.name]) };
        let value = match spans.ascii {
            true => unsafe { Text::from_verified_ascii(&line[spans.value]) },
            false => Text::from_utf8_lossy(&line[spans.value]),
        };

        Ok((name, value))
    }

    /// Parses a field section from already-split lines.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a folded continuation line, which is
    /// obsolete and a smuggling vector, and otherwise as [`Field::spans`].
    pub fn parse_lines(lines: impl IntoIterator<Item = String>) -> Result<Headers, Error> {
        let mut headers = Headers::new();

        for line in lines {
            if line.starts_with([' ', '\t']) {
                return Err(Error::Protocol("field line is folded onto a continuation line".into()));
            }

            let (name, value) = Self::parse_bytes(line.as_bytes())?;
            headers.append_lowercase(name, value);
        }

        Ok(headers)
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
            let Some(end) = scan::find(rest, b'\n') else {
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

        let mut at = *searched;

        while let Some(offset) = scan::find(&data[at..], b'\n') {
            let line_end = at + offset;

            if data.len() < line_end + 3 {
                break;
            }

            if data[line_end + 1] == b'\r' && data[line_end + 2] == b'\n' {
                return Some((line_end + 1, line_end + 3));
            }

            at = line_end + 1;
        }

        *searched = at;
        None
    }
}

/// The chunked transfer coding: a size line, the data, and a CRLF, repeated
/// until a zero-length chunk ends the body.
pub struct Chunk;

impl Chunk {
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
        let mut digits = [0u8; 16];
        let index = Number::hexadecimal(size, &mut digits);

        out.extend_from_slice(&digits[index..]);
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
        let mut out = Vec::with_capacity(data.len() + 20);

        Number::write_hexadecimal(data.len() as u64, &mut out);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");

        out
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
        let Some(end) = scan::find(data, b'\n') else {
            return Ok(None);
        };

        if end == 0 || data[end - 1] != b'\r' {
            return Err(Error::Protocol("chunk size line is not terminated by CRLF".into()));
        }

        let line = &data[..end - 1];
        let digits = line.iter().position(|octet| !octet.is_ascii_hexdigit()).unwrap_or(line.len());
        let size = Self::size(&line[..digits])?;

        if !Self::is_extension(&line[digits..]) {
            return Err(Error::Protocol("chunk extension is malformed".into()));
        }

        Ok(Some((end + 1, size)))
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
    /// messages. Otherwise as [`BodyLength::content_length`].
    pub fn of(message: &Message, method: Option<Method>) -> Result<Self, Error> {
        if message.is_response() && (message.bodyless(method) || message.tunneling(method)) {
            return Ok(Self::None);
        }

        let Some(headers) = message.headers.as_ref() else {
            return if message.is_request() { Ok(Self::None) } else { Ok(Self::Close) };
        };

        let encoded = headers.contains("transfer-encoding");

        // RFC 9112 §6.1: Transfer-Encoding arrived in HTTP/1.1, so an HTTP/1.0
        // message carrying it has most likely passed through something that
        // did not remove the coding it named, and its framing — whatever a
        // Content-Length beside it says — cannot be trusted.
        if encoded && message.version == Version::V1_0 {
            return Err(Error::Protocol("an HTTP/1.0 message carries Transfer-Encoding".into()));
        }

        let declared = Self::declared(headers)?;

        if encoded && declared.is_some() {
            return Err(Error::Protocol("Transfer-Encoding and Content-Length are both present".into()));
        }

        if encoded {
            let applied = Self::codings(headers).filter(|coding| coding.eq_ignore_ascii_case(Self::CHUNKED)).count();

            if applied > 1 {
                return Err(Error::Protocol("the chunked transfer coding is applied more than once".into()));
            }

            let last = Self::codings(headers).last().unwrap_or_default();

            if !last.eq_ignore_ascii_case(Self::CHUNKED) {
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
    /// trimmed, and empty members skipped — RFC 9110 §5.6.1.
    pub fn codings(headers: &Headers) -> impl Iterator<Item = &str> {
        headers
            .get_all("transfer-encoding")
            .flat_map(|value| value.split(','))
            .map(str::trim)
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
        codings.next().is_some_and(|coding| coding.eq_ignore_ascii_case(Self::CHUNKED)) && codings.next().is_none()
    }

    /// The length the `Content-Length` lines of a field section declare, or
    /// `None` when there are none.
    ///
    /// Several lines, or a list in one, are accepted only when every member is
    /// the same number — RFC 9112 §6.3.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when two values disagree, and otherwise as
    /// [`BodyLength::content_length`].
    pub fn declared(headers: &Headers) -> Result<Option<u64>, Error> {
        let mut values = headers.get_all("content-length").flat_map(|value| value.split(',')).map(str::trim);

        let Some(first) = values.next() else {
            return Ok(None);
        };

        let length = Self::content_length(first)?;

        for value in values {
            if Self::content_length(value)? != length {
                return Err(Error::Protocol("Content-Length values disagree".into()));
            }
        }

        Ok(Some(length))
    }

    /// Reads a `Content-Length` value.
    ///
    /// Only digits are accepted — no sign, no whitespace, no `+` — since
    /// anything looser lets two intermediaries read one field as two different
    /// lengths.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the value is not a run of digits, or
    /// does not fit in a `u64`.
    pub fn content_length(value: &str) -> Result<u64, Error> {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Protocol(format!("Content-Length {value:?} is not a number")));
        }

        value.parse().map_err(|_| Error::Protocol(format!("Content-Length {value:?} does not fit")))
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
    transport: T,
    role: Role,
    version: Version,
    id: ConnectionID,
    client: Option<std::net::SocketAddr>,
    limits: H1Limits,
    buffer: Buffer,
    scratch: BytesMut,
    pending: VecDeque<Exchange>,
    closing: bool,
    request_finalizer: crate::finalizer::RequestFinalizer,
    response_finalizer: crate::finalizer::ResponseFinalizer,
    security: Security,
}

impl<T> H1Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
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

        Self {
            transport,
            role,
            version: Version::V1_1,
            id,
            client: None,
            limits,
            buffer,
            scratch: BytesMut::new(),
            pending: VecDeque::new(),
            closing: false,
            request_finalizer: crate::finalizer::RequestFinalizer::default(),
            response_finalizer: crate::finalizer::ResponseFinalizer::new(None),
            security: Security::default(),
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
        self.buffer.capacity()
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
    pub fn upgrade(self) -> (T, Buffer) {
        (self.transport, self.buffer)
    }

    /// Writes octets without flushing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] past [`Limits::write_timeout`], and
    /// [`Error::IO`] when the transport fails.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        sync::Timeout::within(self.limits.write_timeout, self.transport.write_all(data)).await??;
        Ok(())
    }

    /// Writes octets and flushes, both under one deadline.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::write`].
    pub async fn write_flushed(&mut self, data: &[u8]) -> Result<(), Error> {
        let transport = &mut self.transport;

        sync::Timeout::within(self.limits.write_timeout, async move {
            transport.write_all(data).await?;
            transport.flush().await
        })
        .await??;

        Ok(())
    }

    /// Flushes whatever the transport has buffered.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::write`].
    pub async fn flush(&mut self) -> Result<(), Error> {
        sync::Timeout::within(self.limits.write_timeout, self.transport.flush()).await??;
        Ok(())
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

    /// The status a server answers a request that failed with `error`, or
    /// `None` when there is no one left to answer.
    ///
    /// A malformed request is the client's fault and is answered with 400,
    /// and one past a ceiling with `limit` — whichever of 413 or 431 names
    /// the part that was too large. A transport that closed, timed out or
    /// failed has nobody listening.
    pub fn refusal(error: &Error, limit: u16) -> Option<u16> {
        match error {
            Error::Protocol(_) => Some(400),
            Error::Limit(_) => Some(limit),
            Error::Version(_) => Some(505),
            _ => None,
        }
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
    /// closing, as RFC 9112 §9.6 asks of both ends. A response to an HTTP/1.0
    /// request on a connection that is staying up says `keep-alive`, without
    /// which the HTTP/1.0 client would close it — RFC 9112 §9.3.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when more than [`H1Connection::pipeline_depth`]
    /// requests are already awaiting a response, [`Error::IO`] when a
    /// [`Body::File`] cannot be read, and [`Error::Protocol`] for a message
    /// framed in a way its peer could read as something else:
    /// `Transfer-Encoding` beside `Content-Length`, a transfer coding other
    /// than `chunked` alone, `Transfer-Encoding` in or to HTTP/1.0, either
    /// field on a 1xx, a 204 or a 2xx to `CONNECT` (RFC 9112 §6.1, RFC 9110
    /// §8.6), a `Content-Length` that is not the length of the body, and a
    /// trailer RFC 9110 §6.5.1 forbids. Otherwise as [`StartLine::write`],
    /// [`Field::write`] and [`H1Connection::write_flushed`].
    pub async fn send_message(&mut self, message: Message) -> Result<(), Error> {
        if message.method.is_some() && self.pending.len() >= self.pipeline_depth() {
            let reason = format!("more than {} requests are awaiting a response", self.pipeline_depth());
            return Err(Error::Limit(reason));
        }

        let mut message = message;
        self.request_finalizer.finalize(self.role, &mut message);
        self.response_finalizer.finalize(self.role, self.security.secure, &mut message);

        message.materialize().await?;
        message.compress(self.accepted(&message))?;

        let body = match message.body.take().map(Body::into_inline) {
            Some(Ok(data)) => Some(data),
            Some(Err(path)) => Some(Bytes::from(Box::pin(tokio::fs::read(path)).await?)),
            None => None,
        };

        let case = HeaderCase::from_version(message.version);
        let headers = message.headers.as_ref();
        let answering = self.answering(&message);
        let request_version = message.is_response().then(|| self.pending.front().map(|exchange| exchange.version)).flatten();

        let encoded = headers.is_some_and(|headers| headers.contains("transfer-encoding"));
        let declared = headers.map(BodyLength::declared).transpose()?.flatten();
        let length = body.as_ref().map_or(0, |body| body.len() as u64);

        // A 1xx and a 204 are defined to carry no content, so neither framing
        // field may appear on one; a 304 may carry the Content-Length the
        // representation would have had, and so is left out of this.
        let unframed = matches!(message.status_code, Some(100..=199 | 204));
        let bodyless = matches!(message.status_code, Some(100..=199 | 204 | 304));
        let tunnel = message.is_response() && message.tunneling(answering);

        // Whether anything at all may follow the blank line. A 1xx, a 204 and
        // a 304 are terminated by it, and so is every response to HEAD however
        // it is labelled — RFC 9112 §6.3 — and a 2xx to CONNECT, after which
        // the connection carries tunnelled octets. A body written past it
        // would frame nothing, and the peer would read it as the start of the
        // next response. HEAD still carries the fields GET would have carried,
        // so only the octets after the head are dropped, not the length that
        // describes them.
        let framed = !message.bodyless(answering) && !tunnel;

        let forbidden = message.trailers.as_ref().and_then(|trailers| trailers.iter().find(|(name, _)| common::Fields::forbidden_trailer(name)));

        let refused = if encoded && declared.is_some() {
            Some("Transfer-Encoding and Content-Length are both present".to_owned())
        } else if encoded && !headers.is_some_and(BodyLength::understood) {
            Some("Transfer-Encoding names a coding other than chunked alone".to_owned())
        } else if encoded && (message.version == Version::V1_0 || request_version == Some(Version::V1_0)) {
            Some("Transfer-Encoding cannot be sent in or to HTTP/1.0".to_owned())
        } else if (encoded || declared.is_some()) && (unframed || tunnel) {
            Some("a 1xx, a 204 and a 2xx to CONNECT carry neither Transfer-Encoding nor Content-Length".to_owned())
        } else if declared.is_some_and(|declared| declared != length) && !bodyless && (framed || body.is_some()) {
            Some(format!("Content-Length says {} octets but the body is {length}", declared.unwrap_or_default()))
        } else {
            forbidden.map(|(name, _)| format!("field {name:?} cannot appear in a trailer section"))
        };

        if let Some(reason) = refused {
            return Err(Error::Protocol(reason));
        }

        let measured = !encoded && declared.is_none() && !bodyless && !tunnel && (framed || body.is_some());

        self.closing = self.closing || !Persistence::keep_alive(headers, Version::V1_1);
        let closing = self.closing;
        let persisting = !closing
            && message.is_response()
            && !message.is_informational()
            && (message.version == Version::V1_0 || request_version == Some(Version::V1_0));

        let inline = body.as_ref().is_some_and(|body| body.len() <= self.limits.inline_body_size as usize);

        let estimate = 64
            + headers.map_or(0, |headers| headers.len() * 40)
            + if inline { body.as_ref().map_or(0, Bytes::len) + 16 } else { 0 };

        let mut out = std::mem::take(&mut self.scratch);
        out.clear();
        out.reserve(estimate);

        // What follows the body when it is handed over on its own: the CRLF
        // ending its chunk, the last chunk and the trailers.
        let mut tail = BytesMut::new();

        let assembled = (|| -> Result<Option<Bytes>, Error> {
            StartLine::write(&message, &mut out)?;
            out.extend_from_slice(b"\r\n");

            if let Some(headers) = headers {
                Field::write_all(headers, case, &mut out)?;
            }

            if measured {
                match &body {
                    Some(body) => Field::write_content_length(body.len() as u64, case, &mut out),
                    None if message.is_response() => Field::write_content_length(0, case, &mut out),
                    None => {}
                }
            }

            if !headers.is_some_and(|headers| headers.contains("connection")) {
                if closing {
                    Field::write("connection", "close", case, &mut out)?;
                } else if persisting {
                    Field::write("connection", "keep-alive", case, &mut out)?;
                }
            }

            out.extend_from_slice(b"\r\n");

            Ok(match (encoded && framed, body.filter(|_| framed)) {
                (true, body) => {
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
                    if let Some(trailers) = &message.trailers {
                        Field::write_all(trailers, case, end)?;
                    }
                    end.extend_from_slice(b"\r\n");

                    separate
                }

                (false, Some(body)) if inline => {
                    out.extend_from_slice(&body);
                    None
                }

                (false, body) => body,
            })
        })();

        let trailing = match assembled {
            Ok(trailing) => trailing,
            Err(error) => {
                self.scratch = out;
                return Err(error);
            }
        };

        let method = message.method;
        let version = message.version;
        let informational = message.is_informational();
        drop(message);

        match trailing {
            Some(body) if !tail.is_empty() => {
                self.write(&out).await?;
                self.write(&body).await?;
                self.write_flushed(&tail).await?;
            }
            Some(body) => {
                self.write(&out).await?;
                self.write_flushed(&body).await?;
            }
            None => self.write_flushed(&out).await?,
        }

        out.clear();
        common::Buffer::reclaim_bytes(&mut out, self.limits.idle_capacity as usize);
        self.scratch = out;

        match method {
            Some(method) => self.pending.push_back(Exchange::new(method, None, version)),
            None if self.role.is_server() && !informational => drop(self.pending.pop_front()),
            None => {}
        }

        Ok(())
    }

    /// Reads one whole message.
    ///
    /// A server answers a request it refuses before reporting the failure,
    /// since a client that sent something malformed is owed an explanation:
    /// the status [`StartLine::error_status`] picks for a request line it
    /// cannot parse, 400 for a field section, target or `Host` it cannot use
    /// (RFC 9112 §3.2), 501 for a transfer coding it does not implement (RFC
    /// 9112 §6.1), 413 for content past [`H1Limits::max_message_body_size`] —
    /// before any `100 Continue` invites it — and 417 for an expectation it
    /// cannot meet. It does so only when no earlier request is still awaiting
    /// its answer, since anything sent then would be read as that answer.
    ///
    /// A client takes each response as the answer to the oldest request still
    /// outstanding, a 1xx other than 101 leaving that request outstanding for
    /// the final response — RFC 9112 §9.3. A response with no request
    /// outstanding is refused.
    ///
    /// A request body arrives as it was sent, `Content-Encoding` and all: a
    /// server does not decode what any client can send it, since a few
    /// kilobytes of coded content can decode into gigabytes. A handler that
    /// wants the decoded body calls [`Message::decompress`] with a ceiling of
    /// its choosing. A response body, which only arrives because this end
    /// asked for it, is decoded up to
    /// [`H1Limits::max_decompressed_body_size`].
    ///
    /// Whatever the failure, the connection is marked for closing: what is
    /// left in the buffer may be part of the message that failed, and reading
    /// it as the start of the next one is how one stream is read as two.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] when the peer is done, [`Error::Limit`] when
    /// the message goes past [`Limits::max_message_size`] or one of the other
    /// ceilings, [`Error::Protocol`] for the refusals above, and otherwise as
    /// the parsers above.
    pub async fn receive_message(&mut self) -> Result<Message, Error> {
        let mut refusal: Option<u16> = None;

        let received = async {
            let max = self.limits.max_startline_size as usize;
            let mut length = Line::end(&mut self.buffer, &mut self.transport, max, self.limits.read_timeout).await?;

            // RFC 9112 §2.2: a server reading a request line ignores at least
            // one empty line before it, which is what an older client leaves
            // behind after a body. Exactly one, so a peer cannot spend the
            // connection sending them.
            if length == 0 && self.role.is_server() {
                self.buffer.consume(2);
                length = Line::end(&mut self.buffer, &mut self.transport, max, self.limits.read_timeout).await?;
            }

            let mut message = match StartLine::parse_bytes(&self.buffer.as_slice()[..length]) {
                Ok(message) => {
                    self.buffer.consume(length + 2);
                    message
                }
                Err(error) => {
                    refusal = Some(StartLine::error_status_bytes(&self.buffer.as_slice()[..length]));
                    self.buffer.consume(length + 2);
                    return Err(error);
                }
            };

            if self.role.is_server() && !message.is_request() {
                refusal = Some(400);
                return Err(Error::Protocol("a server was sent a response".into()));
            }

            if self.role.is_client() && message.is_request() {
                return Err(Error::Protocol("a client was sent a request".into()));
            }

            // RFC 9112 §9.3: a response answers the oldest request that has
            // not had its final response yet, so a 1xx leaves that request
            // where it is. A 101 is final for this protocol, which ends here.
            let method = match message.is_response() {
                true => {
                    let Some(exchange) = self.pending.front().copied() else {
                        return Err(Error::Protocol("a response arrived with no request outstanding".into()));
                    };

                    if !message.is_informational() || message.status_code == Some(101) {
                        self.pending.pop_front();
                    }

                    Some(exchange.method)
                }
                false => None,
            };

            let (headers, block) = self.read_header_block().await.inspect_err(|error| refusal = Self::refusal(error, 431))?;
            let head = length as u64 + 4 + block as u64;

            message.headers = Some(headers);
            message.connection_id = Some(self.id.clone());
            message.client = self.client;
            self.security.apply(&mut message);

            self.closing = self.closing || !Persistence::keep_alive(message.headers.as_ref(), message.version);

            let limit = self.limits.max_message_size;
            let Some(mut budget) = limit.checked_sub(head) else {
                refusal = Some(431);
                return Err(Error::Limit(format!("message head of {head} octets exceeds {limit}")));
            };

            if self.role.is_server() {
                Routing::settle(&mut message).inspect_err(|_| refusal = Some(400))?;
            }

            let length = BodyLength::of(&message, method).inspect_err(|_| refusal = Some(400))?;

            // BodyLength::of only needs chunked to come last to find the end;
            // whatever came before it would be handed on still applied, with
            // nothing saying so. RFC 9112 §6.1 answers that with 501.
            let encoded = message.headers.as_ref().is_some_and(|headers| headers.contains("transfer-encoding"));
            if encoded && length != BodyLength::None && !message.headers.as_ref().is_some_and(BodyLength::understood) {
                refusal = Some(501);
                return Err(Error::Protocol("Transfer-Encoding names a coding other than chunked alone".into()));
            }

            // RFC 9112 §6.3: a response that runs until the connection closes
            // leaves nothing behind it to read.
            if length == BodyLength::Close {
                self.closing = true;
            }

            if self.role.is_server() {
                let ceiling = self.limits.max_message_body_size.min(budget);

                if let BodyLength::Fixed(size) = length
                    && size > ceiling
                {
                    refusal = Some(413);
                    return Err(Error::Limit(format!("body of {size} octets exceeds {ceiling}")));
                }

                if Expectation::unmet(message.headers.as_ref(), message.version) {
                    refusal = Some(Expectation::FAILED);
                    return Err(Error::Protocol("the request carries an expectation this server cannot meet".into()));
                }

                if self.pending.len() >= self.pipeline_depth() {
                    let reason = format!("more than {} requests are awaiting an answer", self.pipeline_depth());
                    return Err(Error::Limit(reason));
                }

                // RFC 9110 §10.1.1: a server that reads a 100-continue
                // expectation must answer it, with either the interim status
                // or a final one, before the client will send what follows.
                // Answering it here rather than leaving it to a handler is
                // what keeps a client that waits for permission from waiting
                // out its own deadline — and it is only sent once every check
                // that could refuse the content has passed.
                if length != BodyLength::None && Expectation::requested(message.headers.as_ref(), message.version) {
                    let interim = Message::response(Expectation::STATUS, self.version);
                    Box::pin(self.send_message(interim)).await?;
                }
            }

            message.body = match length {
                BodyLength::None => None,
                _ => self.receive_body(length, &mut budget).await.inspect_err(|error| refusal = Self::refusal(error, 413))?.map(Body::Data),
            };

            if length == BodyLength::Chunked {
                let (trailers, block) = self.read_header_block().await.inspect_err(|error| refusal = Self::refusal(error, 431))?;

                if block as u64 > budget {
                    refusal = Some(413);
                    return Err(Error::Limit(format!("message exceeds {limit} octets")));
                }

                // RFC 9110 §6.5.1: a trailer arrives after the message was
                // framed and routed, so one that would have changed either
                // is refused rather than handed on beside the fields.
                if let Some((name, _)) = trailers.iter().find(|(name, _)| common::Fields::forbidden_trailer(name)) {
                    refusal = Some(400);
                    return Err(Error::Protocol(format!("field {name:?} cannot appear in a trailer section")));
                }

                message.trailers = Some(trailers);
            }

            if self.role.is_client() {
                message.decompress(self.limits.max_decompressed_body_size)?;
            }

            if let Some(exchange) = self.role.is_server().then(|| Exchange::of(&message)).flatten() {
                self.pending.push_back(exchange);
            }

            self.buffer.reclaim(self.limits.idle_capacity as usize);
            Ok::<Message, Error>(message)
        }
        .await;

        if received.is_err() {
            self.closing = true;

            if let Some(status) = refusal.filter(|_| self.role.is_server() && self.pending.is_empty()) {
                let _ = Box::pin(self.reject(status)).await;
            }
        }

        received
    }

    /// Reads a field section on its own, such as a trailer section.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::read_header_block`].
    pub async fn receive_headers(&mut self) -> Result<Headers, Error> {
        Ok(self.read_header_block().await?.0)
    }

    /// Reads a field section, returning it and how many octets it occupied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] past [`Limits::max_headers_size`],
    /// [`Error::Closed`] when the transport ends first, and otherwise as
    /// [`Buffer::fill`] and [`Field::parse_block`].
    pub async fn read_header_block(&mut self) -> Result<(Headers, usize), Error> {
        let max = self.limits.max_headers_size;
        let mut searched = 0usize;

        let (fields, consumed) = loop {
            if let Some(found) = Field::block_end(self.buffer.as_slice(), &mut searched) {
                break found;
            }

            if self.buffer.len() as u64 > max {
                return Err(Error::Limit(format!("header block exceeds {max} octets")));
            }

            if !self.buffer.fill(&mut self.transport, self.limits.read_timeout).await? {
                return Err(Error::Closed);
            }
        };

        if fields as u64 > max {
            return Err(Error::Limit(format!("header block exceeds {max} octets")));
        }

        let headers = Field::parse_block(&self.buffer.as_slice()[..fields], self.limits.max_header_count as usize)?;
        self.buffer.consume(consumed);

        Ok((headers, consumed))
    }

    /// [`H1Connection::read_body`], reporting an empty body as no body at all.
    ///
    /// # Errors
    ///
    /// As [`H1Connection::read_body`].
    pub async fn receive_body(&mut self, length: BodyLength, budget: &mut u64) -> Result<Option<Bytes>, Error> {
        Ok(self.read_body(length, budget).await?.filter(|body| !body.is_empty()))
    }

    /// Reads a message body framed as `length` says.
    ///
    /// `budget` is what remains of [`Limits::max_message_size`] once the head
    /// has been counted, and every octet the body takes off the wire is spent
    /// from it — chunk size lines, extensions and the CRLF after each chunk
    /// included, so that a body of empty chunks or long extensions costs what
    /// it occupies (CVE-2024-22019 was the absence of exactly this). The
    /// content itself is further held to [`Limits::max_message_body_size`],
    /// and each chunk size line, read whole however it arrived, to
    /// [`Limits::max_chunk_header_size`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] when the body goes past either ceiling or a
    /// chunk size line past [`Limits::max_chunk_header_size`],
    /// [`Error::Closed`] when the transport ends mid-body,
    /// [`Error::Protocol`] for chunk data not followed by CRLF, and otherwise
    /// as [`Buffer::require`], [`Chunk::parse_size`] and [`Buffer::fill`].
    pub async fn read_body(&mut self, length: BodyLength, budget: &mut u64) -> Result<Option<Bytes>, Error> {
        let limit = self.limits.max_message_body_size.min(*budget);

        match length {
            BodyLength::None => Ok(None),

            BodyLength::Fixed(size) => {
                if size > limit {
                    return Err(Error::Limit(format!("body of {size} octets exceeds {limit}")));
                }

                let octets = usize::try_from(size).map_err(|_| Error::Limit(format!("body of {size} octets exceeds what this platform can address")))?;

                self.buffer.require(&mut self.transport, octets, self.limits.read_timeout).await?;
                *budget -= size;
                Ok(Some(self.buffer.take(octets).freeze()))
            }

            BodyLength::Chunked => {
                let line = self.limits.max_chunk_header_size as usize;
                let mut body = BytesMut::new();

                loop {
                    let Some((start, size)) = Chunk::parse_size(self.buffer.as_slice())? else {
                        if self.buffer.len() > line {
                            return Err(Error::Limit(format!("chunk size line exceeds {line} octets")));
                        }

                        if !self.buffer.fill(&mut self.transport, self.limits.read_timeout).await? {
                            return Err(Error::Closed);
                        }
                        continue;
                    };

                    if start - 2 > line {
                        return Err(Error::Limit(format!("chunk size line exceeds {line} octets")));
                    }

                    if (body.len() as u64).saturating_add(size as u64) > limit {
                        return Err(Error::Limit(format!("chunked body exceeds {limit} octets")));
                    }

                    // The size line, the data and the CRLF after it.
                    let occupied = match size {
                        0 => start,
                        _ => start.checked_add(size).and_then(|end| end.checked_add(2)).ok_or_else(|| Error::Limit("chunk size is too large to address".into()))?,
                    };

                    if occupied as u64 > *budget {
                        return Err(Error::Limit(format!("chunked body exceeds the {} octets left of the message", *budget)));
                    }

                    if size == 0 {
                        self.buffer.consume(start);
                        *budget -= occupied as u64;
                        return Ok(Some(body.freeze()));
                    }

                    self.buffer.require(&mut self.transport, occupied, self.limits.read_timeout).await?;

                    if &self.buffer.as_slice()[occupied - 2..occupied] != b"\r\n" {
                        return Err(Error::Protocol("chunk data is not terminated by CRLF".into()));
                    }

                    self.buffer.consume(start);

                    // The first chunk is split off the buffer rather than
                    // copied, which is the whole body when it came as one.
                    if body.is_empty() {
                        body = self.buffer.take(size);
                    } else {
                        body.extend_from_slice(&self.buffer.as_slice()[..size]);
                        self.buffer.consume(size);
                    }

                    self.buffer.consume(2);
                    *budget -= occupied as u64;
                }
            }

            BodyLength::Close => {
                while self.buffer.fill(&mut self.transport, self.limits.read_timeout).await? {
                    if self.buffer.len() as u64 > limit {
                        return Err(Error::Limit(format!("body exceeds {limit} octets")));
                    }
                }

                let size = self.buffer.len();
                *budget -= size as u64;
                Ok(Some(self.buffer.take(size).freeze()))
            }
        }
    }
}

impl<T> Connection for H1Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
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
        !self.closing
    }

    fn security(&self) -> Security {
        self.security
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
        let _ = self.transport.flush().await;
        let _ = self.transport.shutdown().await;
    }
}
