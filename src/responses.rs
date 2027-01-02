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
use crate::helpers::octets::Octets;
use crate::types::{Body, BodyStream, Headers, Message, Method, Request, Response, Version};

/// HTTP status code semantics every version shares.
///
/// The reason phrase belongs to no one version — only HTTP/1.x ever writes it
/// on the wire, but the meaning of a code is the same everywhere.
pub struct Status;

impl Status {
    /// The status codes a response may carry, in any version.
    ///
    /// RFC 9110 §15: "All valid status codes are within the range of 100 to
    /// 599, inclusive." Three digits alone would admit 000 to 099 and 600 to
    /// 999, which no recipient knows how to frame or classify.
    pub const CODES: std::ops::RangeInclusive<u16> = 100..=599;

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
    pub fn new(content_type: impl Into<Octets>, content: impl Into<String>) -> Response {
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
///
/// The path is used as given: nothing here confines it to a directory, so a
/// caller that derives it from a request must reject traversal (`..`,
/// absolute paths, links out of the tree) before handing it over.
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
    /// - `GET` and `HEAD` alone are served; another of the methods
    ///   [`Method`] has a variant for is `405` with `Allow: GET, HEAD`, and an
    ///   extension method ([`Method::Other`]) is `501` (RFC 9110 §9.1). A path that does not exist or is not a regular
    ///   file is `404` (a FIFO or a device is refused without being waited
    ///   on; see [`BodyStream::open_file`]), one that may not be read is
    ///   `403`, and any other failure to open it is `500`.
    /// - `path` is opened as given, links followed. Nothing here keeps it
    ///   inside a directory: a caller that builds it from a request target
    ///   must itself reject `..` segments, absolute paths, and links that
    ///   lead out of the tree it means to serve.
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
    ///   `Content-Type`. A `Range` that does not parse is ignored and the
    ///   whole file is sent, as §14.2 allows.
    /// - Several ranges are merged where they overlap or nearly touch
    ///   ([`ByteRange::parse_set`]); what is left is answered as
    ///   `multipart/byteranges` (§14.6), with the parts in the order the
    ///   request named them, or as a single range when only one is. A
    ///   non-zero suffix range of an empty file is satisfiable (§14.1.1) but
    ///   selects nothing a `206` could describe, so the empty file is sent
    ///   whole, as `200`.
    /// - `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` and `Range`
    ///   each hold one value; one sent on more than one field line is
    ///   ignored (§13.1.3, §13.1.4), and an `If-Range` so sent never matches
    ///   (§13.1.5), so the whole file is sent. More than [`FileResponse::MAX_RANGES`] ranges is ignored and
    ///   the whole file sent instead, so a request for many small or
    ///   overlapping ranges never costs more than the file itself.
    pub async fn serve(request: &Request, path: impl Into<String>) -> Response {
        Self::serve_ranges(request, path, Self::MAX_RANGES).await
    }

    /// The most ranges [`FileResponse::serve`] answers in one response.
    ///
    /// Apache httpd's `MaxRanges` defaults to 200; a browser or a download
    /// manager asks for one or a handful, and each range costs a part
    /// header and a seek, so 16 leaves room for real clients and none for
    /// a request built to multiply the work.
    pub const MAX_RANGES: usize = 16;

    /// [`FileResponse::serve`], answering at most `max_ranges` ranges in one
    /// response; zero answers no multi-range request.
    pub async fn serve_ranges(request: &Request, path: impl Into<String>, max_ranges: usize) -> Response {
        let path = path.into();

        match request.method {
            Method::GET | Method::HEAD => {}
            // RFC 9110 §9.1: a method the server does not recognise SHOULD
            // be answered 501; one it knows but the resource does not allow,
            // 405 with Allow (§15.5.6).
            Method::Other(_) => return Response::new(501),
            _ => return Response::new(405).with_header("allow", "GET, HEAD"),
        }

        // Opened so that a FIFO or a device is refused at once, rather than
        // waited on (BodyStream::open_file).
        let (file, metadata) = match BodyStream::open_measured(&path).await {
            Ok(opened) => opened,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => return Response::new(404),
            Err(error) => return Response::new(Self::failure(&error)),
        };

        let size = metadata.len();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
        let modified = metadata.modified().ok().and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok());
        // RFC 9110 §8.8.2.1: a modification time in the future "MUST" be
        // replaced with the message origination date.
        let last_modified = modified.map(|modified| modified.as_secs().min(now));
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
        // RFC 9110 §13.1.3, §13.1.4 and §13.1.5: a date or an If-Range
        // validator is one value, and a field that carries more than one
        // member is ignored. An HTTP-date holds a comma of its own, so a
        // field line cannot be split into members; one line is taken as the
        // value (a list on it does not parse as a date), and a field sent on
        // several lines is taken as absent.
        let single = |name: &'static str| {
            let mut lines = fields.get_all_bytes(name);
            match (lines.next(), lines.next()) {
                (Some(line), None) => Some(line),
                _ => None,
            }
        };
        let date = |name: &'static str| single(name).and_then(|line| std::str::from_utf8(line).ok()).and_then(|value| HTTPDate::parse(value.trim(), now));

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
        // alone, and only while If-Range still names this version. An
        // If-Range sent on several lines is not one validator, so its
        // condition is false and the Range is ignored, as is one that is not
        // UTF-8, which cannot name this version.
        let ranged = request.method == Method::GET
            && fields.contains("range")
            && (!fields.contains("if-range")
                || single("if-range")
                    .and_then(|line| std::str::from_utf8(line).ok())
                    .is_some_and(|validator| EntityTag::still(validator.trim(), tag.as_deref(), last_modified, now)));

        // A Range is one ranges-specifier (§14.2), so one sent on several
        // lines is malformed and ignored rather than read from its first.
        let range = single("range").filter(|_| ranged).and_then(|line| std::str::from_utf8(line).ok());
        let ranges = match range.map(|value| ByteRange::parse_set(value, size, max_ranges.max(1))) {
            Some(ByteRanges::Unsatisfiable) => {
                headers.remove("content-type");
                headers.append_lowercase("content-range", format!("bytes */{size}"));
                return Response { headers, ..Response::new(416) };
            }
            Some(ByteRanges::Satisfiable(ranges)) if ranges.len() == 1 || max_ranges > 1 => ranges,
            Some(_) | None => Vec::new(),
        };

        if ranges.len() > 1 {
            let media = headers.get("content-type").unwrap_or("application/octet-stream").to_string();
            let body = match ByteRangesBody::new(file, &ranges, size, &media) {
                Ok(body) => body,
                Err(error) => return Response::new(Self::failure(&error)),
            };
            headers.set("content-type", format!("multipart/byteranges; boundary={}", body.boundary()));
            let length = body.length();
            return Response { headers, body: Some(Body::Stream(BodyStream::new(body, Some(length)))), ..Response::new(206) };
        }

        let (status_code, start, length) = match ranges.first() {
            Some(&(start, end)) => {
                headers.append_lowercase("content-range", format!("bytes {start}-{end}/{size}"));
                (206, start, end - start + 1)
            }
            None => (200, 0, size),
        };

        match BodyStream::range_of(file, &metadata, start, length).await {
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
    /// unit other than `bytes`, a malformed set, more than one range, or a
    /// non-zero suffix of an empty representation, which is satisfiable
    /// (RFC 9110 §14.1.1) but selects no octets for a `206` to carry.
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
                // §14.1.1: a non-zero suffix is satisfiable even on an empty
                // representation, but it asks for no octets, and
                // Content-Range has no form for zero of them (§14.4); the
                // whole representation, empty, is the answer.
                Some(_) if size == 0 => Self::Ignored,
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

/// What a `Range` field asks of a representation when several ranges may
/// be answered; see [`ByteRange::parse_set`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteRanges {
    /// The ranges to send, as first and last octet offsets, both inclusive:
    /// none overlapping or nearly touching another, in the order the
    /// request named them (RFC 9110 §14.6), a merged range taking the place
    /// of the earliest range it absorbed.
    Satisfiable(Vec<(u64, u64)>),
    /// A well-formed set none of whose ranges asks for octets that exist.
    Unsatisfiable,
    /// Something to ignore and send the whole representation instead.
    Ignored,
}

impl ByteRange {
    /// How close two ranges may come before [`ByteRange::parse_set`] merges
    /// them: a part header costs about this much, so sending the gap is
    /// cheaper than starting another part (RFC 9110 §14.2 suggests merging
    /// ranges separated by small gaps).
    pub const COALESCE_GAP: u64 = 80;

    /// Reads a `Range` field value that may hold several ranges, against a
    /// representation of `size` octets.
    ///
    /// Each range is read as [`ByteRange::parse`] reads one; those that ask
    /// for nothing that exists are dropped, and the set is unsatisfiable
    /// only when all of them are (RFC 9110 §14.1.1). The rest are merged
    /// where they overlap or lie within [`ByteRange::COALESCE_GAP`] of each
    /// other, which is what keeps a request for the same octets many times
    /// over from costing more than the representation, and are returned in
    /// the order the request named them, as §14.6 asks of the parts: a
    /// merged range stands where the earliest of the ranges it absorbed
    /// stood. A set of more than `max` ranges as sent, one with any range
    /// that does not parse, or one with a non-zero suffix of an empty
    /// representation (see [`ByteRange::parse`]) is [`ByteRanges::Ignored`]
    /// (§14.2).
    pub fn parse_set(value: &str, size: u64, max: usize) -> ByteRanges {
        let Some((unit, set)) = value.trim().split_once('=') else {
            return ByteRanges::Ignored;
        };

        if !unit.trim().eq_ignore_ascii_case("bytes") {
            return ByteRanges::Ignored;
        }

        let mut ranges = Vec::new();
        let mut count = 0;

        for range in set.split(',').map(str::trim).filter(|range| !range.is_empty()) {
            count += 1;
            if count > max {
                return ByteRanges::Ignored;
            }

            match Self::parse(&format!("bytes={range}"), size) {
                Self::Satisfiable(first, last) => ranges.push((first, last)),
                Self::Unsatisfiable => {}
                Self::Ignored => return ByteRanges::Ignored,
            }
        }

        if count == 0 {
            return ByteRanges::Ignored;
        }

        if ranges.is_empty() {
            return ByteRanges::Unsatisfiable;
        }

        // Merging needs the ranges by offset; each keeps the position it was
        // named at, and a merged range the smallest of those it absorbed, so
        // the request's order can be put back afterwards.
        let mut ordered: Vec<(u64, u64, usize)> = ranges.into_iter().enumerate().map(|(position, (first, last))| (first, last, position)).collect();
        ordered.sort_unstable();

        let mut merged: Vec<(u64, u64, usize)> = Vec::with_capacity(ordered.len());
        for (first, last, position) in ordered {
            match merged.last_mut() {
                Some(previous) if first <= previous.1.saturating_add(Self::COALESCE_GAP + 1) => {
                    previous.1 = previous.1.max(last);
                    previous.2 = previous.2.min(position);
                }
                _ => merged.push((first, last, position)),
            }
        }

        merged.sort_unstable_by_key(|&(_, _, position)| position);
        ByteRanges::Satisfiable(merged.into_iter().map(|(first, last, _)| (first, last)).collect())
    }
}

/// A `multipart/byteranges` body (RFC 9110 §14.6): several ranges of one
/// file, each a part with its own `Content-Type` and `Content-Range`, read
/// from the file a piece at a time as it is sent.
pub struct ByteRangesBody {
    file: tokio::fs::File,
    segments: std::collections::VecDeque<Segment>,
    boundary: String,
    length: u64,
    seek: Seek,
}

/// One stretch of a [`ByteRangesBody`].
enum Segment {
    /// Octets of the multipart framing.
    Framing(bytes::Bytes),
    /// A range of the file, as its offset and how many octets are left.
    File(u64, u64),
}

impl ByteRangesBody {
    /// The body answering `ranges` of `file`, which is `size` octets of
    /// `media`, under a fresh random boundary.
    ///
    /// # Errors
    ///
    /// Returns the [`std::io::Error`] the random source failed with.
    pub fn new(file: tokio::fs::File, ranges: &[(u64, u64)], size: u64, media: &str) -> Result<Self, std::io::Error> {
        let mut random = [0u8; 12];
        crate::helpers::random::Random::fill(&mut random)?;
        let boundary: String = random.iter().map(|octet| format!("{octet:02x}")).collect();

        let mut segments = std::collections::VecDeque::with_capacity(ranges.len() * 2 + 1);
        let mut length = 0u64;

        for (index, (first, last)) in ranges.iter().enumerate() {
            let lead = if index == 0 { "" } else { "\r\n" };
            let head = format!("{lead}--{boundary}\r\ncontent-type: {media}\r\ncontent-range: bytes {first}-{last}/{size}\r\n\r\n");
            length += head.len() as u64 + (last - first + 1);
            segments.push_back(Segment::Framing(bytes::Bytes::from(head)));
            segments.push_back(Segment::File(*first, last - first + 1));
        }

        let tail = format!("\r\n--{boundary}--\r\n");
        length += tail.len() as u64;
        segments.push_back(Segment::Framing(bytes::Bytes::from(tail)));

        Ok(Self { file, segments, boundary, length, seek: Seek::Needed })
    }

    /// The boundary between the parts.
    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    /// The body's whole length, framing included.
    pub fn length(&self) -> u64 {
        self.length
    }
}

impl tokio::io::AsyncRead for ByteRangesBody {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        use tokio::io::AsyncSeek;

        let this = &mut *self;

        // No room asks for nothing, and a read that returns nothing into no
        // room is not the end of the file.
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.segments.front_mut() {
                None => return Poll::Ready(Ok(())),
                Some(Segment::Framing(octets)) => {
                    let length = octets.len().min(buffer.remaining());
                    buffer.put_slice(&octets.split_to(length));
                    if octets.is_empty() {
                        this.segments.pop_front();
                    }
                    return Poll::Ready(Ok(()));
                }
                Some(Segment::File(_, 0)) => {
                    this.segments.pop_front();
                }
                Some(Segment::File(offset, left)) => {
                    // The file is positioned once per range: seeking is
                    // started, completed, and then reads follow on.
                    if this.seek == Seek::Needed {
                        std::pin::Pin::new(&mut this.file).start_seek(std::io::SeekFrom::Start(*offset))?;
                        this.seek = Seek::Started;
                    }

                    if this.seek == Seek::Started {
                        match std::pin::Pin::new(&mut this.file).poll_complete(context) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(_)) => this.seek = Seek::Done,
                        }
                    }

                    let want = usize::try_from(*left).unwrap_or(usize::MAX).min(buffer.remaining());
                    let mut window = tokio::io::ReadBuf::new(buffer.initialize_unfilled_to(want));
                    match std::pin::Pin::new(&mut this.file).poll_read(context, &mut window) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {}
                    }

                    let read = window.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "the file is shorter than it was when its ranges were chosen",
                        )));
                    }

                    buffer.advance(read);
                    *offset += read as u64;
                    *left -= read as u64;
                    if *left == 0 {
                        this.segments.pop_front();
                        this.seek = Seek::Needed;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

/// Where a [`ByteRangesBody`] is in positioning its file for a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seek {
    Needed,
    Started,
    Done,
}

/// A redirect, `307 Temporary Redirect` by default, which keeps the method.
///
/// `301`, `302`, `303` and `308` are the other redirect codes (RFC 9110
/// §15.4); pass one to [`Response::with_status_code`].
pub struct RedirectResponse;

impl RedirectResponse {
    /// A redirect to `location`.
    pub fn new(location: impl Into<Octets>) -> Response {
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
