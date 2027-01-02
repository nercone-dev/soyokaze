//! Multipart bodies and HTML form submissions.
//!
//! [`MultipartParser`] reads a `multipart/*` body (RFC 2046 §5.1) as it
//! arrives, a piece at a time, handing out each part's fields and then its
//! content in pieces, so a large upload never has to be held whole. Every
//! ceiling a peer could push against — parts, a part's field section, a
//! part's content, the body as a whole — is a field of [`MultipartLimits`].
//!
//! [`Form`] is the convenience on top: the fields of an HTML form, read from
//! `application/x-www-form-urlencoded` or `multipart/form-data` (RFC 7578)
//! into memory, under the same limits. [`Request::form`] reads a request's.
//!
//! [`Request::form`]: crate::types::Request::form

use bytes::{Buf, Bytes, BytesMut};

use crate::errors::Error;
use crate::types::Headers;

/// The ceilings a multipart body, or a form, is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLimits {
    /// The most parts (or, for a URL-encoded form, fields). 128 by default.
    pub max_parts: u32,
    /// The longest field section of one part, its blank line included.
    /// 8 KiB by default.
    pub max_header_size: u32,
    /// The longest content of one part. 16 MiB by default.
    pub max_part_size: u64,
    /// The longest body as a whole, preamble and epilogue included. 64 MiB
    /// by default.
    pub max_size: u64,
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self { max_parts: Self::MAX_PARTS, max_header_size: Self::MAX_HEADER_SIZE, max_part_size: Self::MAX_PART_SIZE, max_size: Self::MAX_SIZE }
    }
}

impl MultipartLimits {
    /// The default for [`MultipartLimits::max_parts`]; Werkzeug and Starlette
    /// allow 1000 fields but a form rarely has more than a few dozen, and
    /// every part costs a field section.
    pub const MAX_PARTS: u32 = 128;
    /// The default for [`MultipartLimits::max_header_size`]; a part carries
    /// two or three short fields, and 8 KiB is what servers allow a whole
    /// request's field section.
    pub const MAX_HEADER_SIZE: u32 = 8 * 1024;
    /// The default for [`MultipartLimits::max_part_size`].
    pub const MAX_PART_SIZE: u64 = 16 * 1024 * 1024;
    /// The default for [`MultipartLimits::max_size`].
    pub const MAX_SIZE: u64 = 64 * 1024 * 1024;
}

/// What [`MultipartParser::next_event`] hands out, in order: for each part, its
/// fields, its content in any number of pieces, and its end; then the end of
/// the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartEvent {
    /// A part begins, with its field section.
    Part(Headers),
    /// A piece of the current part's content.
    Data(Bytes),
    /// The current part has ended.
    PartEnd,
    /// The closing delimiter has been read; what follows is the epilogue,
    /// which is ignored.
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before the first delimiter.
    Preamble,
    /// Just after a delimiter: `--` ends the body, a CRLF starts a part.
    Delimited,
    /// Reading a part's field section.
    Fields,
    /// Just after a part's fields, before the blank line that its content,
    /// if it has any, follows.
    Blank,
    /// Reading a part's content.
    Content,
    /// The closing delimiter was read.
    Done,
}

/// A `multipart/*` body read as it arrives (RFC 2046 §5.1.1).
///
/// Feed it with [`MultipartParser::push`] and take what it found with
/// [`MultipartParser::next_event`] until that returns `None`, then push more; tell
/// it the body has ended with [`MultipartParser::finish`]. It holds at most
/// a field section, or a delimiter's length of content, at a time.
///
/// ```
/// use soyokaze::multipart::{MultipartEvent, MultipartLimits, MultipartParser};
///
/// let mut parser = MultipartParser::new("XyZ", MultipartLimits::default()).unwrap();
/// parser.push(b"--XyZ\r\ncontent-disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XyZ--\r\n").unwrap();
/// parser.finish().unwrap();
///
/// let mut content = Vec::new();
/// while let Some(event) = parser.next_event().unwrap() {
///     if let MultipartEvent::Data(piece) = event {
///         content.extend_from_slice(&piece);
///     }
/// }
/// assert_eq!(content, b"hello");
/// ```
#[derive(Debug)]
pub struct MultipartParser {
    /// `CRLF--boundary`: the delimiter as it appears after content.
    delimiter: Vec<u8>,
    limits: MultipartLimits,
    buffer: BytesMut,
    state: State,
    parts: u32,
    part_size: u64,
    total: u64,
    finished: bool,
    /// Whether the buffer still begins at the first octet of the body, so
    /// that a delimiter without its leading CRLF may start it (RFC 2046
    /// §5.1.1: a delimiter occurs only at the beginning of a line).
    at_start: bool,
    /// How far into the buffer the search for the end of a field section
    /// has got, so that a section arriving in pieces is scanned once.
    scanned: usize,
}

impl MultipartParser {
    /// The longest boundary RFC 2046 §5.1.1 allows.
    pub const MAX_BOUNDARY: usize = 70;

    /// A parser for a body delimited by `boundary`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a boundary RFC 2046 §5.1.1 does not
    /// allow: empty, longer than 70 characters, holding a character outside
    /// `bchars`, or ending with a space.
    pub fn new(boundary: &str, limits: MultipartLimits) -> Result<Self, Error> {
        if !Self::valid_boundary(boundary) {
            return Err(Error::Protocol("the multipart boundary is not one RFC 2046 allows".into()));
        }

        let mut delimiter = b"\r\n--".to_vec();
        delimiter.extend_from_slice(boundary.as_bytes());

        Ok(Self {
            delimiter,
            limits,
            buffer: BytesMut::new(),
            state: State::Preamble,
            parts: 0,
            part_size: 0,
            total: 0,
            finished: false,
            at_start: true,
            scanned: 0,
        })
    }

    /// Whether `boundary` is one RFC 2046 §5.1.1 allows:
    /// `0*69<bchars> bcharsnospace`.
    pub fn valid_boundary(boundary: &str) -> bool {
        let bchar = |octet: u8| octet.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&octet);
        !boundary.is_empty() && boundary.len() <= Self::MAX_BOUNDARY && boundary.bytes().all(bchar) && !boundary.ends_with(' ')
    }

    /// The `boundary` parameter of a `Content-Type` naming `multipart/` and
    /// `subtype`, or `None` when the type is another or has no boundary.
    ///
    /// The type and parameter names are matched without regard to case, and
    /// a quoted boundary has its quoting taken off.
    pub fn boundary(content_type: &str, subtype: &str) -> Option<String> {
        let mut parts = content_type.split(';');
        let media = parts.next()?.trim();
        let (kind, sub) = media.split_once('/')?;
        if !kind.trim().eq_ignore_ascii_case("multipart") || !sub.trim().eq_ignore_ascii_case(subtype) {
            return None;
        }

        Parameters::find(content_type, "boundary")
    }

    /// Takes in the next piece of the body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] after [`MultipartParser::finish`], and
    /// [`Error::Limit`] once the body runs past
    /// [`MultipartLimits::max_size`].
    pub fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.finished {
            return Err(Error::Invalid("the multipart body has already ended".into()));
        }

        self.total += data.len() as u64;
        if self.total > self.limits.max_size {
            return Err(Error::Limit(format!("a multipart body is longer than {}", self.limits.max_size)));
        }

        // The epilogue is read past, not kept.
        if self.state != State::Done {
            self.buffer.extend_from_slice(data);
        }

        Ok(())
    }

    /// Says the body has ended; what is still buffered is handed out by
    /// [`MultipartParser::next_event`], which fails if the body ended short.
    ///
    /// # Errors
    ///
    /// None yet; the signature leaves room for a check that cannot wait.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.finished = true;
        Ok(())
    }

    /// Whether the closing delimiter has been read.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// The next thing found in what has been pushed, or `None` when more has
    /// to be pushed first (or, once [`MultipartEvent::End`] was handed out,
    /// for good).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a delimiter followed by anything but
    /// `--` or (after optional whitespace) CRLF, a field section that does
    /// not parse, or a body that ends before its closing delimiter once
    /// [`MultipartParser::finish`] was called; [`Error::Limit`] past
    /// [`MultipartLimits::max_parts`], [`MultipartLimits::max_header_size`]
    /// or [`MultipartLimits::max_part_size`].
    pub fn next_event(&mut self) -> Result<Option<MultipartEvent>, Error> {
        loop {
            match self.state {
                State::Preamble => {
                    // The first delimiter may start the body, without the
                    // CRLF before it; only there, as anywhere else it would
                    // not begin a line.
                    let bare = &self.delimiter[2..];
                    if self.at_start && self.buffer.starts_with(bare) {
                        self.buffer.advance(bare.len());
                        self.state = State::Delimited;
                        continue;
                    }

                    match Self::find(&self.buffer, &self.delimiter) {
                        Some(at) => {
                            self.buffer.advance(at + self.delimiter.len());
                            self.state = State::Delimited;
                        }
                        None => {
                            // Keep only what could still begin a delimiter.
                            let keep = self.delimiter.len() - 1;
                            if self.at_start && bare.starts_with(&self.buffer) {
                                return self.starved();
                            }
                            if self.buffer.len() > keep {
                                let drop = self.buffer.len() - keep;
                                self.buffer.advance(drop);
                                self.at_start = false;
                            }
                            return self.starved();
                        }
                    }
                }
                State::Delimited => {
                    if self.buffer.len() < 2 {
                        return self.starved();
                    }

                    if self.buffer.starts_with(b"--") {
                        self.buffer.clear();
                        self.state = State::Done;
                        return Ok(Some(MultipartEvent::End));
                    }

                    // RFC 2046 §5.1.1: transport padding (LWSP) may follow a
                    // delimiter before its CRLF.
                    let padding = self.buffer.iter().position(|octet| *octet != b' ' && *octet != b'\t').unwrap_or(self.buffer.len());
                    if padding > 1024 {
                        return Err(Error::Protocol("a multipart delimiter is followed by too much padding".into()));
                    }
                    if self.buffer.len() < padding + 2 {
                        return self.starved();
                    }
                    if &self.buffer[padding..padding + 2] != b"\r\n" {
                        return Err(Error::Protocol("a multipart delimiter is followed by neither -- nor CRLF".into()));
                    }

                    self.buffer.advance(padding + 2);
                    self.parts += 1;
                    if self.parts > self.limits.max_parts {
                        return Err(Error::Limit(format!("a multipart body has more than {} parts", self.limits.max_parts)));
                    }
                    self.state = State::Fields;
                }
                State::Fields => {
                    let max = self.limits.max_header_size as usize;
                    let end = match self.buffer.starts_with(b"\r\n") {
                        // No fields at all (RFC 2046 §5.1.1 allows it).
                        true => Some(0),
                        false => {
                            // Resume where the last search stopped, less what
                            // could be the start of a CRLF CRLF cut in two.
                            let from = self.scanned.saturating_sub(3);
                            Self::find(&self.buffer[from..], b"\r\n\r\n").map(|at| from + at + 2)
                        }
                    };

                    let Some(end) = end else {
                        self.scanned = self.buffer.len();
                        if self.buffer.len() > max {
                            return Err(Error::Limit(format!("a multipart field section is longer than {max}")));
                        }
                        return self.starved();
                    };

                    if end + 2 > max {
                        return Err(Error::Limit(format!("a multipart field section is longer than {max}")));
                    }

                    let headers = Self::fields(&self.buffer[..end])?;
                    self.buffer.advance(end);
                    self.scanned = 0;
                    self.part_size = 0;
                    self.state = State::Blank;
                    return Ok(Some(MultipartEvent::Part(headers)));
                }
                State::Blank => {
                    // `body-part := MIME-part-headers [CRLF *OCTET]` (RFC 2046
                    // §5.1.1): the CRLF is optional, and the one here is the
                    // delimiter's own when a delimiter is what it begins.
                    if self.buffer.starts_with(&self.delimiter) {
                        self.state = State::Content;
                    } else if self.delimiter.starts_with(&self.buffer) {
                        return self.starved();
                    } else {
                        self.buffer.advance(2);
                        self.state = State::Content;
                    }
                }
                State::Content => {
                    if let Some(at) = Self::find(&self.buffer, &self.delimiter) {
                        if at > 0 {
                            self.count(at as u64)?;
                            return Ok(Some(MultipartEvent::Data(self.buffer.split_to(at).freeze())));
                        }
                        self.buffer.advance(self.delimiter.len());
                        self.state = State::Delimited;
                        return Ok(Some(MultipartEvent::PartEnd));
                    }

                    // Everything but what could be the start of a delimiter
                    // is content.
                    let keep = self.delimiter.len() - 1;
                    if self.buffer.len() > keep {
                        let take = self.buffer.len() - keep;
                        self.count(take as u64)?;
                        return Ok(Some(MultipartEvent::Data(self.buffer.split_to(take).freeze())));
                    }

                    return self.starved();
                }
                State::Done => return Ok(None),
            }
        }
    }

    /// `None`, or an error when the body has ended and nothing more will
    /// come.
    fn starved(&self) -> Result<Option<MultipartEvent>, Error> {
        match self.finished {
            true => Err(Error::Protocol("the multipart body ended before its closing delimiter".into())),
            false => Ok(None),
        }
    }

    fn count(&mut self, octets: u64) -> Result<(), Error> {
        self.part_size += octets;
        match self.part_size > self.limits.max_part_size {
            true => Err(Error::Limit(format!("a multipart part is longer than {}", self.limits.max_part_size))),
            false => Ok(()),
        }
    }

    /// Where `needle` first occurs in `haystack`.
    pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let first = *needle.first()?;
        let mut from = 0;

        while let Some(offset) = haystack.get(from..)?.iter().position(|octet| *octet == first) {
            let at = from + offset;
            if haystack.len() - at < needle.len() {
                return None;
            }
            if &haystack[at..at + needle.len()] == needle {
                return Some(at);
            }
            from = at + 1;
        }

        None
    }

    /// Parses a part's field section: lines of `name: value` each ended by
    /// CRLF, with no folding (RFC 7578 §4.8 leaves none to a sender, and
    /// RFC 9112 §5.2 has a recipient refuse it).
    fn fields(section: &[u8]) -> Result<Headers, Error> {
        let mut headers = Headers::new();
        let invalid = || Error::Protocol("a multipart part has a malformed field".into());

        for line in section.split(|octet| *octet == b'\n').filter(|line| !line.is_empty()) {
            let line = line.strip_suffix(b"\r").ok_or_else(invalid)?;
            let colon = line.iter().position(|octet| *octet == b':').ok_or_else(invalid)?;
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|octet| crate::forwarded::Forwarded::is_tchar(*octet)) {
                return Err(invalid());
            }
            let value = crate::helpers::scan::Scan::trim_whitespace(&line[colon + 1..]);
            if value.iter().any(|octet| (*octet < 0x20 && *octet != b'\t') || *octet == 0x7f) {
                return Err(invalid());
            }
            let name = std::str::from_utf8(name).map_err(|_| invalid())?.to_ascii_lowercase();
            headers.append(name, value.to_vec());
        }

        Ok(headers)
    }
}

/// Parameters of a field value such as `Content-Type` or
/// `Content-Disposition`: `; name=value` pairs after the first item.
pub struct Parameters;

impl Parameters {
    /// The value of parameter `name` (matched without regard to case), its
    /// quoting taken off, or `None` when it is absent.
    pub fn find(value: &str, name: &str) -> Option<String> {
        let mut rest = value.split_once(';')?.1;

        loop {
            rest = rest.trim_start_matches([' ', '\t', ';']);

            // A parameter with no `=` is passed over, and does not take the
            // name of the one after it.
            let end = rest.find(['=', ';'])?;
            if rest[end..].starts_with(';') {
                rest = &rest[end..];
                continue;
            }
            let key = rest[..end].trim_matches([' ', '\t']);
            let after = rest[end + 1..].trim_start_matches([' ', '\t']);

            let (found, remainder) = match after.strip_prefix('"') {
                Some(quoted) => Self::quoted(quoted)?,
                None => {
                    let end = after.find(';').unwrap_or(after.len());
                    (after[..end].trim_matches([' ', '\t']).to_string(), &after[end..])
                }
            };

            if key.eq_ignore_ascii_case(name) {
                return Some(found);
            }

            // Anything between a closing quote and the next `;` belongs to no
            // parameter.
            rest = &remainder[remainder.find(';')?..];
        }
    }
}

impl Parameters {
    /// Reads a quoted value off the front of `text`, which starts just after
    /// the opening quote, and returns it with what follows the closing one,
    /// or `None` when it is not closed.
    ///
    /// Two kinds of sender are read. RFC 9110 §5.6.4 escapes a quote and a
    /// backslash with a backslash. A browser escapes only a quote, a CR and an
    /// LF, as `%22`, `%0D` and `%0A` (HTML §4.10.21.8, "must not perform any
    /// other escapes"), so in a file name it sends a backslash stands for
    /// itself. A backslash therefore escapes only a quote or another
    /// backslash; and an escaped quote that another parameter or nothing
    /// follows ends the value after all, when reading on finds no closing
    /// quote that one does.
    pub fn quoted(text: &str) -> Option<(String, &str)> {
        let ends = |rest: &str| matches!(rest.trim_start_matches([' ', '\t']).chars().next(), None | Some(';'));
        let mut found = String::new();
        let mut chars = text.char_indices().peekable();
        // The first escaped quote that could end the value: how much of the
        // value came before its backslash, and what follows the quote.
        let mut candidate = None;

        while let Some((index, character)) = chars.next() {
            match character {
                '"' => {
                    let rest = &text[index + 1..];
                    if candidate.is_some() && !ends(rest) {
                        break;
                    }
                    return Some((found, rest));
                }
                '\\' => match chars.next_if(|(_, next)| matches!(next, '"' | '\\')) {
                    Some((at, escaped)) => {
                        let rest = &text[at + 1..];
                        if escaped == '"' && candidate.is_none() && ends(rest) {
                            candidate = Some((found.len(), rest));
                        }
                        found.push(escaped);
                    }
                    None => found.push('\\'),
                },
                other => found.push(other),
            }
        }

        let (kept, rest) = candidate?;
        found.truncate(kept);
        found.push('\\');
        Some((found, rest))
    }
}

/// One field of a submitted form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    /// The field's name.
    pub name: String,
    /// The name of the file it holds, for a file field of a
    /// `multipart/form-data` form (RFC 7578 §4.2).
    pub filename: Option<String>,
    /// The part's `Content-Type`, for a `multipart/form-data` form.
    pub content_type: Option<String>,
    /// The field's value: the file's content, for a file.
    pub value: Bytes,
}

impl FormField {
    /// The value as text, when it is UTF-8.
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }
}

/// The fields of a submitted HTML form, in the order they were sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    /// Every field, repeats included.
    pub fields: Vec<FormField>,
}

impl Form {
    /// The media type of a URL-encoded form.
    pub const URLENCODED: &'static str = "application/x-www-form-urlencoded";
    /// The media type of a multipart form.
    pub const MULTIPART: &'static str = "multipart/form-data";

    /// The first field called `name`.
    pub fn get(&self, name: &str) -> Option<&FormField> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Every field called `name`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a FormField> {
        self.fields.iter().filter(move |field| field.name == name)
    }

    /// The first field called `name`, as text.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(FormField::text)
    }

    /// Reads an `application/x-www-form-urlencoded` body, as the WHATWG URL
    /// standard's `application/x-www-form-urlencoded` parser does: `+` is a
    /// space, escapes are decoded, and octets that are not UTF-8 become
    /// U+FFFD.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] for a body longer than
    /// [`MultipartLimits::max_size`] or of more than
    /// [`MultipartLimits::max_parts`] fields.
    pub fn urlencoded(body: &[u8], limits: &MultipartLimits) -> Result<Self, Error> {
        if body.len() as u64 > limits.max_size {
            return Err(Error::Limit(format!("a form is longer than {}", limits.max_size)));
        }

        let count = body.split(|octet| *octet == b'&').filter(|pair| !pair.is_empty()).count();
        if count > limits.max_parts as usize {
            return Err(Error::Limit(format!("a form has more than {} fields", limits.max_parts)));
        }

        let fields = crate::codecs::percent::Form::parse_bytes(body)
            .into_iter()
            .map(|(name, value)| FormField { name, filename: None, content_type: None, value: Bytes::from(value.into_bytes()) })
            .collect();

        Ok(Self { fields })
    }

    /// Takes one part of a `multipart/form-data` body: its fields, as
    /// [`MultipartEvent::Part`] handed them out.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a part whose `Content-Disposition` is
    /// missing, is not `form-data`, or names no field (RFC 7578 §4.2).
    pub fn field(headers: &Headers) -> Result<FormField, Error> {
        // RFC 7578 §5.1 lets a form be in another charset, and a name in one
        // is still a name: read as the URL-encoded form is, octets that are
        // not UTF-8 become U+FFFD.
        let disposition = headers.get_bytes("content-disposition").ok_or_else(|| Error::Protocol("a form part has no Content-Disposition".into()))?;
        let disposition = &*String::from_utf8_lossy(disposition);
        let kind = disposition.split(';').next().unwrap_or_default().trim();
        if !kind.eq_ignore_ascii_case("form-data") {
            return Err(Error::Protocol("a form part's Content-Disposition is not form-data".into()));
        }

        let name = Parameters::find(disposition, "name").ok_or_else(|| Error::Protocol("a form part names no field".into()))?;
        let filename = Parameters::find(disposition, "filename");
        let content_type = headers.get("content-type").map(str::to_string);

        Ok(FormField { name, filename, content_type, value: Bytes::new() })
    }

    /// Reads a whole `multipart/form-data` body held in memory.
    ///
    /// # Errors
    ///
    /// As [`MultipartParser::new`], [`MultipartParser::next_event`] and
    /// [`Form::field`].
    pub fn multipart(boundary: &str, body: &[u8], limits: &MultipartLimits) -> Result<Self, Error> {
        let mut reader = FormReader::new(boundary, *limits)?;
        reader.push(body)?;
        reader.finish()
    }
}

/// Builds a [`Form`] from a `multipart/form-data` body pushed a piece at a
/// time, as it arrives.
#[derive(Debug)]
pub struct FormReader {
    parser: MultipartParser,
    form: Form,
    current: Option<(FormField, BytesMut)>,
}

impl FormReader {
    /// A reader for a body delimited by `boundary`.
    ///
    /// # Errors
    ///
    /// As [`MultipartParser::new`].
    pub fn new(boundary: &str, limits: MultipartLimits) -> Result<Self, Error> {
        Ok(Self { parser: MultipartParser::new(boundary, limits)?, form: Form::default(), current: None })
    }

    /// Takes in the next piece of the body.
    ///
    /// # Errors
    ///
    /// As [`MultipartParser::push`] and [`MultipartParser::next_event`], and as
    /// [`Form::field`] for each part.
    pub fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        self.parser.push(data)?;
        self.drain()
    }

    /// The form, once the body has ended.
    ///
    /// # Errors
    ///
    /// As [`FormReader::push`], and [`Error::Protocol`] when the body ended
    /// before its closing delimiter.
    pub fn finish(mut self) -> Result<Form, Error> {
        self.parser.finish()?;
        self.drain()?;
        Ok(self.form)
    }

    fn drain(&mut self) -> Result<(), Error> {
        while let Some(event) = self.parser.next_event()? {
            match event {
                MultipartEvent::Part(headers) => self.current = Some((Form::field(&headers)?, BytesMut::new())),
                MultipartEvent::Data(piece) => {
                    if let Some((_, value)) = &mut self.current {
                        value.extend_from_slice(&piece);
                    }
                }
                MultipartEvent::PartEnd => {
                    if let Some((mut field, value)) = self.current.take() {
                        field.value = value.freeze();
                        self.form.fields.push(field);
                    }
                }
                MultipartEvent::End => {}
            }
        }
        Ok(())
    }
}
