//! Server-sent events: reading a `text/event-stream` body.
//!
//! [`EventStream`] is the parser of HTML Living Standard §9.2.5 "Parsing an
//! event stream" and §9.2.6 "Interpreting an event stream". It is fed the body
//! in pieces of any size, split anywhere, and hands back each [`Event`] once
//! the blank line that ends it has arrived.
//!
//! ```
//! use soyokaze::sse::{EventLimits, EventStream};
//!
//! let mut stream = EventStream::new(EventLimits::default());
//! stream.push(b"event: quote\ndata: YH").unwrap();
//! stream.push(b"OO\r").unwrap();
//! stream.push(b"\n\r\n").unwrap();
//!
//! let event = stream.next_event().unwrap().unwrap();
//! assert_eq!(event.event, "quote");
//! assert_eq!(event.data, "YHOO");
//! assert!(stream.next_event().unwrap().is_none());
//! ```

use std::borrow::Cow;
use std::mem;

use crate::errors::Error;
use crate::helpers::text::Text;

/// One event, as HTML §9.2.6 dispatches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event type: the last `event` field of the event, or `"message"`
    /// when it had none or an empty one.
    pub event: String,
    /// The `data` fields joined with U+000A LINE FEED, without a final one.
    pub data: String,
    /// The last event ID when the event was dispatched. It is kept from event
    /// to event until an `id` field changes it, and is empty when none has
    /// been set (or one set it to empty).
    ///
    /// Events under one ID share it: a peer sets a long ID once and then
    /// sends any number of events under it for a few octets each, so copying
    /// it into each would let those octets cost thousands.
    pub id: Text,
}

/// How much one event stream may hold in memory.
///
/// HTML §9.2 sets no ceiling; these exist because every octet buffered here
/// was chosen by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLimits {
    /// The longest line, in octets, without its line ending. Also bounds an
    /// event type and an event ID, which are each one line.
    pub max_line: usize,
    /// The most octets an event's data may gather (the line feeds between its
    /// `data` lines included).
    pub max_event: usize,
}

impl EventLimits {
    /// 64 KiB: the default of [`Limits::max_headers_size`], the ceiling the
    /// crate already puts on a block of lines a peer sends.
    ///
    /// [`Limits::max_headers_size`]: crate::types::Limits::max_headers_size
    pub const MAX_LINE: usize = 64 * 1024;
    /// 1 MiB: what [`Limits::compact`] lets one gathered body take, since an
    /// event's data is gathered whole before it is handed over. Larger
    /// payloads belong in a body read as a stream, not in one event.
    ///
    /// [`Limits::compact`]: crate::types::Limits::compact
    pub const MAX_EVENT: usize = 1024 * 1024;
}

impl Default for EventLimits {
    fn default() -> Self {
        Self { max_line: Self::MAX_LINE, max_event: Self::MAX_EVENT }
    }
}

/// An incremental `text/event-stream` parser (HTML §9.2.5, §9.2.6).
///
/// [`EventStream::push`] adds octets as they arrive; [`EventStream::next_event`]
/// reads the lines they complete and returns the next event dispatched, if
/// any. Call `next_event` until it returns `None` before pushing again: lines
/// are only read there, so memory stays at one chunk plus one line plus one
/// event, whatever the chunk holds.
///
/// An error ends the stream: it holds nothing afterwards, `next_event` returns
/// `None` and `push` refuses more.
#[derive(Debug)]
pub struct EventStream {
    limits: EventLimits,
    /// Octets pushed; those before `read` have been parsed.
    input: Vec<u8>,
    read: usize,
    /// How many octets from `read` on are known to hold no line ending, so
    /// that a line arriving in pieces is scanned once.
    scanned: usize,
    /// Whether the first line has been read, after which a BOM is no longer
    /// skipped.
    started: bool,
    /// Whether the last line ended in CR, so an LF that comes next is the
    /// rest of that line ending (CRLF), even across a chunk boundary.
    after_cr: bool,
    /// Whether the body has ended ([`EventStream::finish`]).
    ended: bool,
    /// HTML §9.2.6's data buffer, event type buffer and last event ID buffer.
    data: String,
    event: String,
    id: String,
    /// Whether the ID buffer has changed since the last dispatch. The peer can
    /// set a long ID once and then send only blank lines, so it is not copied
    /// for each of them.
    id_changed: bool,
    /// The last event ID string: the ID buffer as of the last dispatch.
    last_event_id: Text,
    /// The reconnection time, in milliseconds.
    retry: Option<u64>,
}

impl EventStream {
    /// The media type of an event stream (HTML §9.2.5), for `Content-Type`
    /// and `Accept`.
    pub const MEDIA_TYPE: &'static str = "text/event-stream";

    /// An empty stream that holds no more than `limits` allow.
    pub fn new(limits: EventLimits) -> Self {
        Self {
            limits,
            input: Vec::new(),
            read: 0,
            scanned: 0,
            started: false,
            after_cr: false,
            ended: false,
            data: String::new(),
            event: String::new(),
            id: String::new(),
            id_changed: false,
            last_event_id: Text::new(),
            retry: None,
        }
    }

    /// Adds the next octets of the body. They may split a line, a line
    /// ending or a UTF-8 sequence anywhere.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] after [`EventStream::finish`] or an error: the
    /// stream has ended.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), Error> {
        if self.ended {
            return Err(Error::Invalid("pushed to an event stream that has ended".into()));
        }

        self.input.drain(..self.read);
        self.read = 0;
        self.input.extend_from_slice(chunk);
        Ok(())
    }

    /// Marks the end of the body.
    ///
    /// Lines already complete are still read by [`EventStream::next_event`];
    /// after them, a line without its line ending and an event without its
    /// blank line are discarded, as HTML §9.2.6 says for the end of the file.
    pub fn finish(&mut self) {
        self.ended = true;
    }

    /// Reads the lines pushed so far up to the next event dispatched.
    ///
    /// Returns `None` when the lines pushed so far dispatch no further event:
    /// push more, or the stream is over if it has been finished.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when a line grows past [`EventLimits::max_line`] or
    /// an event's data past [`EventLimits::max_event`]. The stream has ended
    /// then.
    pub fn next_event(&mut self) -> Result<Option<Event>, Error> {
        let input = mem::take(&mut self.input);
        let result = self.read_lines(&input);
        self.input = input;

        // At the end of the body, what is left is a partial line and an
        // event without its blank line, both discarded (HTML §9.2.6).
        if result.is_err() || (self.ended && matches!(result, Ok(None))) {
            self.stop();
        }
        result
    }

    /// The next event read from `response`'s body, pushing what it delivers
    /// ([`Response::chunk`]) until an event is dispatched, or `None` once the
    /// body has ended with no further event.
    ///
    /// [`Response::chunk`]: crate::types::Response::chunk
    ///
    /// This is how a client reads a `text/event-stream` response:
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), soyokaze::Error> {
    /// use soyokaze::sse::{EventLimits, EventStream};
    ///
    /// let client = soyokaze::Client::default();
    /// let mut response = client.get("https://example.com/events").header("accept", EventStream::MEDIA_TYPE).await?;
    /// let mut events = EventStream::new(EventLimits::default());
    ///
    /// while let Some(event) = events.next_from(&mut response).await? {
    ///     println!("{}: {}", event.event, event.data);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`EventStream::next_event`], and whatever reading the body fails
    /// with; the stream has ended then.
    pub async fn next_from(&mut self, response: &mut crate::types::Response) -> Result<Option<Event>, Error> {
        loop {
            if let Some(event) = self.next_event()? {
                return Ok(Some(event));
            }
            if self.ended {
                return Ok(None);
            }

            match response.chunk().await {
                Ok(Some(chunk)) => self.push(&chunk)?,
                Ok(None) => self.finish(),
                Err(error) => {
                    self.stop();
                    return Err(error);
                }
            }
        }
    }

    /// The last event ID string (HTML §9.2.6): the ID in force when the last
    /// event was dispatched, which a reconnecting client sends as
    /// `Last-Event-ID`. Empty when there is none.
    ///
    /// An `id` field takes effect here only once a blank line follows it, so
    /// an event cut off by the connection does not move it.
    pub fn last_event_id(&self) -> &str {
        &self.last_event_id
    }

    /// The reconnection time, in milliseconds, from the last valid `retry`
    /// field (HTML §9.2.6), or `None` if none has come.
    ///
    /// A value too large for a `u64` reads as `u64::MAX`.
    pub fn retry(&self) -> Option<u64> {
        self.retry
    }

    /// Reads lines from `input` until one dispatches an event or none is
    /// complete. What is left once none is complete is the caller's to keep
    /// or drop.
    fn read_lines(&mut self, input: &[u8]) -> Result<Option<Event>, Error> {
        loop {
            if self.after_cr && self.read < input.len() {
                if input[self.read] == b'\n' {
                    self.read += 1;
                }
                self.after_cr = false;
            }

            let rest = &input[self.read..];
            let Some(end) = rest[self.scanned..].iter().position(|&octet| octet == b'\r' || octet == b'\n').map(|at| self.scanned + at) else {
                self.scanned = rest.len();
                if !self.ended && rest.len() > self.limits.max_line {
                    return Err(Error::Limit(format!("an event stream line is longer than {} octets", self.limits.max_line)));
                }
                return Ok(None);
            };

            if end > self.limits.max_line {
                return Err(Error::Limit(format!("an event stream line is longer than {} octets", self.limits.max_line)));
            }

            self.after_cr = rest[end] == b'\r';
            self.read += end + 1;
            self.scanned = 0;

            if let Some(event) = self.line(&rest[..end])? {
                return Ok(Some(event));
            }
        }
    }

    /// Processes one line, without its line ending (HTML §9.2.6).
    fn line(&mut self, mut line: &[u8]) -> Result<Option<Event>, Error> {
        if !self.started {
            self.started = true;
            // UTF-8 decode drops one leading BOM, and only at the start of
            // the stream (HTML §9.2.5, Encoding §4.1).
            line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
        }

        // CR and LF never occur inside a UTF-8 sequence, so decoding each line
        // by itself replaces exactly what decoding the whole stream would.
        let line: Cow<str> = String::from_utf8_lossy(line);

        if line.is_empty() {
            return Ok(self.dispatch());
        }
        if line.starts_with(':') {
            return Ok(None);
        }

        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (&*line, ""),
        };
        self.field(field, value)?;
        Ok(None)
    }

    /// Processes the field `field` with `value` (HTML §9.2.6).
    fn field(&mut self, field: &str, value: &str) -> Result<(), Error> {
        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => {
                if self.data.len() + value.len() + 1 > self.limits.max_event {
                    return Err(Error::Limit(format!("an event's data is longer than {} octets", self.limits.max_event)));
                }
                self.data.push_str(value);
                self.data.push('\n');
            }
            "id" if !value.contains('\0') => {
                value.clone_into(&mut self.id);
                self.id_changed = true;
            }
            "retry" if !value.is_empty() && value.bytes().all(|octet| octet.is_ascii_digit()) => {
                let time = value.bytes().try_fold(0u64, |time, digit| time.checked_mul(10)?.checked_add(u64::from(digit - b'0')));
                self.retry = Some(time.unwrap_or(u64::MAX));
            }
            _ => {}
        }
        Ok(())
    }

    /// Dispatches the event gathered so far, if it has data (HTML §9.2.6).
    fn dispatch(&mut self) -> Option<Event> {
        if mem::take(&mut self.id_changed) {
            self.last_event_id = Text::from(&self.id);
        }

        if self.data.is_empty() {
            self.event.clear();
            return None;
        }
        if self.data.ends_with('\n') {
            self.data.pop();
        }

        let event = if self.event.is_empty() { "message".to_owned() } else { mem::take(&mut self.event) };
        Some(Event { event, data: mem::take(&mut self.data), id: self.last_event_id.clone() })
    }

    /// Ends the stream and lets go of everything it holds but the last event
    /// ID and the reconnection time, which outlive it.
    fn stop(&mut self) {
        self.ended = true;
        self.input = Vec::new();
        self.read = 0;
        self.scanned = 0;
        self.data = String::new();
        self.event = String::new();
    }
}
