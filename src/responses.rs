//! Ready-made responses, and what every version shares about status codes.
//!
//! Each type here builds a [`Response`] with its `Content-Type` already set,
//! so a handler can answer in a line, and the result is an ordinary
//! [`Response`] that can be adjusted further before it is returned:
//!
//! ```
//! use soyokaze::{JSONResponse, PlainTextResponse, RedirectResponse};
//!
//! let hello = PlainTextResponse::new("Hello!");
//! let missing = PlainTextResponse::new("Not Found").with_status_code(404);
//! let data = JSONResponse::new(r#"{"ok":true}"#);
//! let moved = RedirectResponse::new("/new").with_status_code(308);
//! # let _ = (hello, missing, data, moved);
//! ```
//!
//! The names are the same in the Python bindings, where each is a subclass of
//! `Response`.
//!
//! `Content-Type` and `Location` carry a single value (RFC 9110 §8.3,
//! §10.2.2), so to send another media type or target, replace the field the
//! response set rather than adding a second one: `with_header` appends.
//!
//! ```
//! use soyokaze::PlainTextResponse;
//!
//! let mut csv = PlainTextResponse::new("a,b\n1,2\n");
//! csv.headers.set("content-type", "text/csv; charset=utf-8");
//! assert_eq!(csv.headers.get_all("content-type").count(), 1);
//! ```
//!
//! The Python `headers=` argument of a ready-made response does this for
//! `Content-Type` (and `Location` on `RedirectResponse`) itself. Text whose
//! type none of the named responses has is better built as a
//! [`TextResponse`] from the start, which every named text response is.

// Each type here names a kind of `Response`, and its `new` builds that
// `Response` rather than a value of the type itself, which is what keeps the
// names the same as the Python classes.
#![allow(clippy::new_ret_no_self)]

use crate::codecs::date::HTTPDate;
use crate::helpers::text::Text;
use crate::types::{Body, BodyStream, Headers, Message, Method, Request, Response, Version};

/// HTTP status code semantics every version shares.
///
/// The reason phrase belongs to no one version — only HTTP/1.x ever writes it
/// on the wire, but the meaning of a code is the same everywhere.
pub struct Status;

impl Status {
    /// The reason phrase conventionally paired with a status code.
    ///
    /// Unknown codes get `"Unknown"`. The phrase carries no meaning on the wire
    /// — recipients act on the code — so this only has to be something
    /// sensible.
    pub fn reason(status_code: u16) -> &'static str {
        match status_code {
            100 => "Continue",
            101 => "Switching Protocols",
            102 => "Processing",
            103 => "Early Hints",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            203 => "Non-Authoritative Information",
            204 => "No Content",
            205 => "Reset Content",
            206 => "Partial Content",
            207 => "Multi-Status",
            208 => "Already Reported",
            226 => "IM Used",
            300 => "Multiple Choices",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            305 => "Use Proxy",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            402 => "Payment Required",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            407 => "Proxy Authentication Required",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            412 => "Precondition Failed",
            413 => "Content Too Large",
            414 => "URI Too Long",
            415 => "Unsupported Media Type",
            416 => "Range Not Satisfiable",
            417 => "Expectation Failed",
            418 => "I'm a teapot",
            421 => "Misdirected Request",
            422 => "Unprocessable Content",
            423 => "Locked",
            424 => "Failed Dependency",
            425 => "Too Early",
            426 => "Upgrade Required",
            428 => "Precondition Required",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            451 => "Unavailable For Legal Reasons",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            505 => "HTTP Version Not Supported",
            506 => "Variant Also Negotiates",
            507 => "Insufficient Storage",
            508 => "Loop Detected",
            510 => "Not Extended",
            511 => "Network Authentication Required",
            _ => "Unknown",
        }
    }
}

/// A `200 OK` carrying text, labelled with whatever media type it is given.
///
/// What the named responses below are built on, for text of a type none of
/// them names: `text/csv; charset=utf-8`, say.
pub struct TextResponse;

impl TextResponse {
    /// A response carrying `content`, labelled `content_type`.
    pub fn new(content_type: impl Into<Text>, content: impl Into<String>) -> Response {
        Response::new(200).with_header("content-type", content_type).with_body(Body::Text(content.into()))
    }
}

/// A `200 OK` of `text/plain; charset=utf-8`.
pub struct PlainTextResponse;

impl PlainTextResponse {
    /// The media type this response is labelled with.
    pub const CONTENT_TYPE: &'static str = "text/plain; charset=utf-8";

    /// A response carrying `content`.
    pub fn new(content: impl Into<String>) -> Response {
        TextResponse::new(Self::CONTENT_TYPE, content)
    }
}

/// A `200 OK` of `text/html; charset=utf-8`.
pub struct HTMLResponse;

impl HTMLResponse {
    /// The media type this response is labelled with.
    pub const CONTENT_TYPE: &'static str = "text/html; charset=utf-8";

    /// A response carrying `content`.
    pub fn new(content: impl Into<String>) -> Response {
        TextResponse::new(Self::CONTENT_TYPE, content)
    }
}

/// A `200 OK` of `text/markdown; charset=utf-8`.
///
/// RFC 7763 §2 makes `charset` a required parameter of `text/markdown`.
pub struct MarkdownResponse;

impl MarkdownResponse {
    /// The media type this response is labelled with.
    pub const CONTENT_TYPE: &'static str = "text/markdown; charset=utf-8";

    /// A response carrying `content`.
    pub fn new(content: impl Into<String>) -> Response {
        TextResponse::new(Self::CONTENT_TYPE, content)
    }
}

/// A `200 OK` of `application/json`.
///
/// RFC 8259 §11 defines no `charset` parameter for `application/json`; JSON
/// exchanged between systems is UTF-8, so none is sent.
pub struct JSONResponse;

impl JSONResponse {
    /// The media type this response is labelled with.
    pub const CONTENT_TYPE: &'static str = "application/json";

    /// A response carrying `content`, which is JSON text already.
    ///
    /// The content is sent as given; nothing checks that it is valid JSON.
    /// The crate has no serializer of its own, so serialize with whichever
    /// one the program already uses. The Python `JSONResponse` takes the
    /// object instead and serializes it with the standard library.
    pub fn new(content: impl Into<String>) -> Response {
        TextResponse::new(Self::CONTENT_TYPE, content)
    }
}

/// A `200 OK` serving a file, typed by its extension.
pub struct FileResponse;

impl FileResponse {
    /// A response serving the file at `path`.
    ///
    /// The file is not opened here — the body stays a [`Body::File`] until
    /// the connection sends it, so a missing or unreadable file surfaces then.
    pub fn new(path: impl Into<String>) -> Response {
        let path = path.into();
        Response::new(200).with_header("content-type", Self::content_type(&path)).with_body(Body::File(path))
    }

    /// Answers `request` with the file at `path`, the way a static file
    /// server does.
    ///
    /// The file is opened here, and everything below is judged from that one
    /// open file, so the answer describes a single version of it:
    ///
    /// - `GET` and `HEAD` alone are served; anything else is `405` with
    ///   `Allow: GET, HEAD`. A path that does not exist or is not a regular
    ///   file is `404`, one that may not be read is `403`, and any other
    ///   failure to open it is `500`.
    /// - The response carries `Last-Modified`, a strong `ETag` made of the
    ///   file's length and modification time, `Accept-Ranges: bytes`, and
    ///   `Content-Length`; the content is read a piece at a time as it is
    ///   sent ([`Body::Stream`]), never held whole.
    /// - The preconditions of RFC 9110 §13.2.2 are evaluated in its order:
    ///   `If-Match`, then `If-Unmodified-Since` when there is no `If-Match`
    ///   (`412` when either fails), then `If-None-Match`, then
    ///   `If-Modified-Since` when there is no `If-None-Match` (`304` when
    ///   either says the client's copy is current).
    /// - A single byte range in `Range` on a `GET` is answered with `206` and
    ///   `Content-Range` (RFC 9110 §14), unless an `If-Range` no longer
    ///   matches, in which case the whole file is sent. A range that starts
    ///   past the end is `416` with `Content-Range: bytes */length`. A `412`
    ///   or `416` carries no content, and so, like a `304`, no
    ///   `Content-Type`. A `Range`
    ///   that does not parse, or that asks for several ranges, is ignored and
    ///   the whole file is sent, as §14.2 allows; that keeps a request for
    ///   many small ranges from costing more than the file itself.
    pub async fn serve(request: &Request, path: impl Into<String>) -> Response {
        let path = path.into();

        if !matches!(request.method, Method::GET | Method::HEAD) {
            return Response::new(405).with_header("allow", "GET, HEAD");
        }

        let file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(error) => return Response::new(Self::failure(&error)),
        };

        let metadata = match file.metadata().await {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => return Response::new(404),
            Err(error) => return Response::new(Self::failure(&error)),
        };

        let size = metadata.len();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
        let modified = metadata.modified().ok().and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok());
        let last_modified = modified.map(|modified| modified.as_secs());
        let tag = modified.map(|modified| EntityTag::of(size, modified.as_nanos()));

        let mut headers = Headers::with_capacity(6);
        headers.append_lowercase("content-type", Self::content_type(&path));
        headers.append_lowercase("accept-ranges", "bytes");
        if let Some(last_modified) = last_modified {
            headers.append_lowercase("last-modified", crate::finalizer::DateCache::format(last_modified));
        }
        if let Some(tag) = &tag {
            headers.append_lowercase("etag", tag.clone());
        }

        let fields = &request.headers;
        let date = |name: &str| fields.get(name).and_then(|value| HTTPDate::parse(value.trim(), now));

        // RFC 9110 §13.2.2, steps 1 to 4.
        let failed = match fields.contains("if-match") {
            true => !EntityTag::matches(fields.get_all("if-match"), tag.as_deref(), true),
            // §13.1.4: ignored when the representation has no
            // modification date.
            false => date("if-unmodified-since").is_some_and(|since| last_modified.is_some_and(|modified| modified > since)),
        };

        // A 412 and a 416 carry no content, so nothing is left for a
        // Content-Type to describe (RFC 9110 §8.3); the validators and
        // Accept-Ranges still describe the selected representation.
        if failed {
            headers.remove("content-type");
            return Response { headers, ..Response::new(412) };
        }

        let current = match fields.contains("if-none-match") {
            true => EntityTag::matches(fields.get_all("if-none-match"), tag.as_deref(), false),
            false => date("if-modified-since").is_some_and(|since| last_modified.is_some_and(|modified| modified <= since)),
        };

        if current {
            headers.remove("content-type");
            headers.remove("accept-ranges");
            return Response { headers, ..Response::new(304) };
        }

        // RFC 9110 §13.2.2 step 5 and §13.1.5: a Range is honoured on a GET
        // alone, and only while If-Range still names this version.
        let ranged = request.method == Method::GET
            && fields.contains("range")
            && fields.get("if-range").is_none_or(|validator| EntityTag::still(validator.trim(), tag.as_deref(), last_modified, now));

        let range = match fields.get("range").filter(|_| ranged).map(|value| ByteRange::parse(value, size)) {
            Some(ByteRange::Unsatisfiable) => {
                headers.remove("content-type");
                headers.append_lowercase("content-range", format!("bytes */{size}"));
                return Response { headers, ..Response::new(416) };
            }
            Some(ByteRange::Satisfiable(start, end)) => Some((start, end)),
            Some(ByteRange::Ignored) | None => None,
        };

        let (status_code, start, length) = match range {
            Some((start, end)) => {
                headers.append_lowercase("content-range", format!("bytes {start}-{end}/{size}"));
                (206, start, end - start + 1)
            }
            None => (200, 0, size),
        };

        match BodyStream::open_range(file, start, length).await {
            Ok(stream) => Response { headers, body: Some(Body::Stream(stream)), ..Response::new(status_code) },
            Err(error) => Response::new(Self::failure(&error)),
        }
    }

    /// The status a failure to open or inspect a file is answered with.
    pub fn failure(error: &std::io::Error) -> u16 {
        match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory | std::io::ErrorKind::IsADirectory => 404,
            std::io::ErrorKind::PermissionDenied => 403,
            _ => 500,
        }
    }

    /// The media type a path's extension suggests.
    ///
    /// The extension is matched case-insensitively, and anything unrecognised —
    /// including a path with no extension at all — becomes
    /// `application/octet-stream`. No `charset` is claimed for text types,
    /// since nothing is known about how the file is encoded — except
    /// Markdown, for which RFC 7763 §2 requires one, and UTF-8 is claimed.
    pub fn content_type(path: &str) -> &'static str {
        let extension = path.rsplit('/').next().unwrap_or(path).rsplit_once('.').map(|(_, extension)| extension);

        match extension.map(str::to_ascii_lowercase).as_deref() {
            Some("html" | "htm") => "text/html",
            Some("css") => "text/css",
            Some("js" | "mjs") => "text/javascript",
            Some("txt") => "text/plain",
            // RFC 7763 §2 makes charset required on text/markdown, with no
            // default, so a Markdown file is labelled UTF-8, as almost all are.
            Some("md" | "markdown") => MarkdownResponse::CONTENT_TYPE,
            Some("csv") => "text/csv",
            Some("xml") => "application/xml",
            Some("json") => JSONResponse::CONTENT_TYPE,
            Some("pdf") => "application/pdf",
            Some("wasm") => "application/wasm",
            Some("zip") => "application/zip",
            Some("gz") => "application/gzip",
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("gif") => "image/gif",
            Some("webp") => "image/webp",
            Some("avif") => "image/avif",
            Some("svg") => "image/svg+xml",
            Some("ico") => "image/vnd.microsoft.icon",
            Some("mp3") => "audio/mpeg",
            Some("ogg") => "audio/ogg",
            Some("wav") => "audio/wav",
            Some("mp4") => "video/mp4",
            Some("webm") => "video/webm",
            Some("woff") => "font/woff",
            Some("woff2") => "font/woff2",
            Some("ttf") => "font/ttf",
            Some("otf") => "font/otf",
            _ => "application/octet-stream",
        }
    }
}

/// Entity tags, the validators of RFC 9110 §8.8.3.
pub struct EntityTag;

impl EntityTag {
    /// A strong entity tag for a file of `size` octets last modified
    /// `modified` nanoseconds after the epoch.
    ///
    /// Strong in the sense of RFC 9110 §8.8.1: a file rewritten in place
    /// changes its modification time, so two versions that share a tag share
    /// their content as well, which is what lets a range of one be combined
    /// with a range of the other.
    pub fn of(size: u64, modified: u128) -> String {
        format!("\"{size:x}-{modified:x}\"")
    }

    /// Splits a list of entity tags (`#entity-tag`) into its tags, `*`
    /// included, or `None` when the list does not parse.
    pub fn list(value: &str) -> Option<Vec<&str>> {
        let mut tags = Vec::new();
        let mut rest = value.trim_start_matches([' ', '\t', ',']);

        while !rest.is_empty() {
            let (tag, after) = match rest.strip_prefix('*') {
                Some(after) => ("*", after),
                None => {
                    let opaque = rest.strip_prefix("W/").unwrap_or(rest);
                    let body = opaque.strip_prefix('"')?;
                    let close = body.find('"')?;

                    // etagc = %x21 / %x23-7E / obs-text
                    if !body[..close].bytes().all(|octet| octet == 0x21 || (0x23..=0x7e).contains(&octet) || octet >= 0x80) {
                        return None;
                    }

                    let tagged = rest.len() - opaque.len() + 1 + close + 1;
                    (&rest[..tagged], &rest[tagged..])
                }
            };

            tags.push(tag);
            let after = after.trim_start_matches([' ', '\t']);
            rest = match after.strip_prefix(',') {
                Some(after) => after.trim_start_matches([' ', '\t', ',']),
                None if after.is_empty() => after,
                None => return None,
            };
        }

        Some(tags)
    }

    /// Whether a weak tag `W/"x"` or a strong one `"x"` is weak.
    pub fn is_weak(tag: &str) -> bool {
        tag.starts_with("W/")
    }

    /// The opaque part of a tag, quotes included, for comparison.
    pub fn opaque(tag: &str) -> &str {
        tag.strip_prefix("W/").unwrap_or(tag)
    }

    /// Whether any of the fields' lists names `current`.
    ///
    /// `*` matches whenever there is a current representation. `strong`
    /// selects the strong comparison of RFC 9110 §8.8.3.2, which `If-Match`
    /// uses and under which a weak tag matches nothing; otherwise the weak
    /// comparison, which `If-None-Match` uses. A list that does not parse
    /// matches nothing.
    pub fn matches<'a>(fields: impl Iterator<Item = &'a str>, current: Option<&str>, strong: bool) -> bool {
        let mut any = false;

        for value in fields {
            let Some(tags) = Self::list(value) else {
                continue;
            };

            any |= tags.iter().any(|tag| match (*tag, current) {
                ("*", _) => true,
                (_, None) => false,
                (tag, Some(current)) if strong => !Self::is_weak(tag) && !Self::is_weak(current) && tag == current,
                (tag, Some(current)) => Self::opaque(tag) == Self::opaque(current),
            });
        }

        any
    }

    /// Whether an `If-Range` validator still names the current
    /// representation (RFC 9110 §13.1.5).
    ///
    /// An entity tag must match strongly. A date must equal `Last-Modified`
    /// exactly, and is taken as a validator at all only when that date is
    /// strong — at least a second before `now`, since a file modified within
    /// the same second can change again without its date changing.
    pub fn still(validator: &str, current: Option<&str>, last_modified: Option<u64>, now: u64) -> bool {
        if validator.starts_with('"') || validator.starts_with("W/") {
            return !Self::is_weak(validator) && current.is_some_and(|current| current == validator);
        }

        match (HTTPDate::parse(validator, now), last_modified) {
            (Some(date), Some(modified)) => date == modified && modified < now,
            _ => false,
        }
    }
}

/// What a `Range` field asks of a representation, under RFC 9110 §14.1.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// One range, as the first and last octet offsets, both inclusive.
    Satisfiable(u64, u64),
    /// A well-formed request for octets none of which exist.
    Unsatisfiable,
    /// Something to ignore and send the whole representation instead: a
    /// unit other than `bytes`, a malformed set, or more than one range.
    Ignored,
}

impl ByteRange {
    /// Reads a `Range` field value against a representation of `size`
    /// octets.
    ///
    /// A last offset past the end is cut back to the end; a suffix longer
    /// than the representation is the whole of it (§14.1.2). A set of more
    /// than one range is [`ByteRange::Ignored`], since answering it would
    /// need `multipart/byteranges`, and a server may always send the whole
    /// representation instead (§14.2).
    pub fn parse(value: &str, size: u64) -> Self {
        let Some((unit, set)) = value.trim().split_once('=') else {
            return Self::Ignored;
        };

        if !unit.trim().eq_ignore_ascii_case("bytes") {
            return Self::Ignored;
        }

        let mut ranges = set.split(',').map(str::trim).filter(|range| !range.is_empty());
        let (Some(range), None) = (ranges.next(), ranges.next()) else {
            return Self::Ignored;
        };

        let Some((first, last)) = range.split_once('-') else {
            return Self::Ignored;
        };

        let number = |text: &str| (!text.is_empty() && text.bytes().all(|octet| octet.is_ascii_digit())).then(|| text.parse::<u64>().ok()).flatten();

        match (first.trim(), last.trim()) {
            ("", suffix) => match number(suffix) {
                None => Self::Ignored,
                Some(0) => Self::Unsatisfiable,
                Some(_) if size == 0 => Self::Unsatisfiable,
                Some(suffix) => Self::Satisfiable(size - suffix.min(size), size - 1),
            },
            (first, "") => match number(first) {
                None => Self::Ignored,
                Some(first) if first >= size => Self::Unsatisfiable,
                Some(first) => Self::Satisfiable(first, size - 1),
            },
            (first, last) => match (number(first), number(last)) {
                (Some(first), Some(last)) if first <= last => match first >= size {
                    true => Self::Unsatisfiable,
                    false => Self::Satisfiable(first, last.min(size - 1)),
                },
                _ => Self::Ignored,
            },
        }
    }
}

/// A redirect, `307 Temporary Redirect` by default, which keeps the method.
///
/// `301`, `302`, `303` and `308` are the other redirect codes (RFC 9110
/// §15.4); pass one to [`Response::with_status_code`].
pub struct RedirectResponse;

impl RedirectResponse {
    /// A redirect to `location`.
    pub fn new(location: impl Into<Text>) -> Response {
        Response::new(307).with_header("location", location)
    }
}

impl Message {
    /// The `426 Upgrade Required` sent when an upgrade does not check out.
    ///
    /// Tells the client which protocol is expected, so it can retry
    /// correctly. The `Upgrade` and `Connection` fields only belong on
    /// HTTP/1.x, where they mean anything. Whatever else the refused protocol
    /// owes the client — a version field, say — is for its module to append.
    pub fn upgrade_required(request: &Message, version: Version, protocol: &str) -> Message {
        let mut headers = Headers::new();
        if version.major() == 1 {
            headers.append("upgrade", protocol);
            headers.append("connection", "Upgrade");
        }

        let mut response = Self::response(426, version);
        response.stream_id = request.stream_id;
        response.headers = headers;
        response
    }
}
