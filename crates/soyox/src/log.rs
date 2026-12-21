//! The access log and the error log.
//!
//! Each log is written by a thread of its own, fed through a bounded queue:
//! a request never waits on a disk, and when the disk falls behind, lines
//! are dropped and counted ([`LogWriter::dropped`]) rather than held in
//! memory without bound or allowed to slow every request down.
//!
//! The access log is JSON lines. What it records is chosen for privacy: no
//! cookies, no `Authorization`, no `User-Agent` or `Referer`, and no query
//! string unless the configuration asks for it.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{LogLevel, LogTarget};

/// A clock reading written as an RFC 3339 timestamp in UTC.
pub struct Timestamp;

impl Timestamp {
    /// `time` as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
    pub fn format(time: SystemTime) -> String {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        let seconds = since.as_secs();
        let (year, month, day) = Self::civil(seconds / 86_400);
        let of_day = seconds % 86_400;
        format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", of_day / 3600, of_day / 60 % 60, of_day % 60, since.subsec_millis())
    }

    /// The proleptic Gregorian date `days` after 1970-01-01, by Howard
    /// Hinnant's `civil_from_days`.
    pub fn civil(days: u64) -> (u64, u64, u64) {
        let z = days + 719_468;
        let era = z / 146_097;
        let day_of_era = z - era * 146_097;
        let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
        let year = year_of_era + era * 400 + u64::from(month <= 2);
        (year, month, day)
    }
}

/// Writing JSON.
pub struct JSON;

impl JSON {
    /// Appends `text` to `out` as a JSON string (RFC 8259 §7), quotes
    /// included.
    pub fn string(out: &mut String, text: &str) {
        out.push('"');
        for character in text.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                character if (character as u32) < 0x20 || character == '\u{7f}' => {
                    let _ = write!(out, "\\u{:04x}", character as u32);
                }
                character => out.push(character),
            }
        }
        out.push('"');
    }
}

/// A log's writer thread and its queue.
#[derive(Debug)]
pub struct LogWriter {
    /// Lines, and `None` to tell the thread to finish.
    sender: SyncSender<Option<String>>,
    thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
}

impl LogWriter {
    /// A writer to `target` queueing at most `capacity` lines, or `None`
    /// for [`LogTarget::Off`]. A file is opened (created, appended to) now.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be opened or the thread
    /// cannot be started.
    pub fn open(target: &LogTarget, capacity: usize, dropped: Arc<AtomicU64>) -> Result<Option<Self>, String> {
        let output: Box<dyn std::io::Write + Send> = match target {
            LogTarget::Off => return Ok(None),
            LogTarget::Stderr => Box::new(std::io::stderr()),
            LogTarget::Stdout => Box::new(std::io::stdout()),
            LogTarget::File(path) => Box::new(std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|error| format!("{path:?}: {error}"))?),
        };
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Option<String>>(capacity.max(1));
        let thread = std::thread::Builder::new()
            .name("soyox-log".to_owned())
            .spawn(move || {
                let mut output = std::io::BufWriter::new(output);
                while let Ok(Some(line)) = receiver.recv() {
                    let _ = output.write_all(line.as_bytes());
                    // Lines already queued go out in one write; the buffer is
                    // flushed once the queue is empty, so a quiet server's
                    // last line is never left sitting in memory.
                    let mut finished = false;
                    while let Ok(next) = receiver.try_recv() {
                        match next {
                            Some(line) => {
                                let _ = output.write_all(line.as_bytes());
                            }
                            None => {
                                finished = true;
                                break;
                            }
                        }
                    }
                    let _ = output.flush();
                    if finished {
                        break;
                    }
                }
                let _ = output.flush();
            })
            .map_err(|error| error.to_string())?;
        Ok(Some(Self { sender, thread: std::sync::Mutex::new(Some(thread)), dropped }))
    }

    /// Checks that `target` could be opened, without opening (or creating)
    /// anything: a file's directory must exist.
    ///
    /// # Errors
    ///
    /// Returns a message when it could not.
    pub fn check(target: &LogTarget) -> Result<(), String> {
        let LogTarget::File(path) = target else {
            return Ok(());
        };
        let directory = std::path::Path::new(path).parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        match directory.is_dir() {
            true => Ok(()),
            false => Err(format!("{path:?}: the directory {} does not exist", directory.display())),
        }
    }

    /// Queues `line` (which ends with a newline), or drops and counts it
    /// when the queue is full.
    pub fn write(&self, line: String) {
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.sender.try_send(Some(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lines dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Writes out what is queued and waits for the thread to finish. This
    /// blocks, so it is for the end of the process (from a blocking
    /// context); lines written after it are dropped.
    pub fn close(&self) {
        let _ = self.sender.send(None);
        let thread = self.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for LogWriter {
    /// Tells the thread to finish once it has written what is queued,
    /// without waiting for it: a writer is often dropped on a runtime
    /// thread (the last request of a replaced configuration), which must
    /// not block on a disk.
    fn drop(&mut self) {
        let _ = self.sender.try_send(None);
    }
}

/// The error log.
#[derive(Debug)]
pub struct ErrorLog {
    writer: Option<LogWriter>,
    level: LogLevel,
}

impl ErrorLog {
    /// An error log to `writer` writing lines at `level` or more severe.
    pub fn new(writer: Option<LogWriter>, level: LogLevel) -> Self {
        Self { writer, level }
    }

    /// Writes out what is queued and waits; see [`LogWriter::close`].
    pub fn close(&self) {
        if let Some(writer) = &self.writer {
            writer.close();
        }
    }

    /// A log that writes nothing.
    pub fn off() -> Self {
        Self { writer: None, level: LogLevel::Error }
    }

    /// Writes `message` at `level`, if the log takes that level.
    pub fn log(&self, level: LogLevel, message: &str) {
        let Some(writer) = &self.writer else {
            return;
        };
        if level > self.level {
            return;
        }
        let name = match level {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
        };
        let message: String = message.chars().map(|character| if character.is_control() { ' ' } else { character }).collect();
        writer.write(format!("{} [{name}] {message}\n", Timestamp::format(SystemTime::now())));
    }

    /// [`ErrorLog::log`] at [`LogLevel::Error`].
    pub fn error(&self, message: &str) {
        self.log(LogLevel::Error, message);
    }

    /// [`ErrorLog::log`] at [`LogLevel::Warn`].
    pub fn warn(&self, message: &str) {
        self.log(LogLevel::Warn, message);
    }

    /// [`ErrorLog::log`] at [`LogLevel::Info`].
    pub fn info(&self, message: &str) {
        self.log(LogLevel::Info, message);
    }
}

/// One access log line.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccessRecord {
    /// When the request arrived.
    pub time: Option<SystemTime>,
    /// The listener's name.
    pub listener: String,
    /// The client, as resolved through trusted proxies.
    pub client: Option<IpAddr>,
    /// The method.
    pub method: String,
    /// The target: the path, and the query only when configured.
    pub target: String,
    /// The host asked for.
    pub host: Option<String>,
    /// The version.
    pub version: &'static str,
    /// The status sent.
    pub status: u16,
    /// Body octets sent, when known.
    pub bytes: Option<u64>,
    /// Seconds from the request's arrival to its response's end.
    pub duration: f64,
    /// The upstream server that answered, for a proxied request.
    pub upstream: Option<String>,
    /// The request ID.
    pub request_id: Option<String>,
}

impl AccessRecord {
    /// The record as one JSON line, newline included.
    pub fn to_json(&self) -> String {
        let mut line = String::with_capacity(256);
        line.push_str("{\"time\":");
        JSON::string(&mut line, &Timestamp::format(self.time.unwrap_or_else(SystemTime::now)));
        line.push_str(",\"listener\":");
        JSON::string(&mut line, &self.listener);
        line.push_str(",\"client\":");
        match self.client {
            Some(client) => JSON::string(&mut line, &client.to_string()),
            None => line.push_str("null"),
        }
        line.push_str(",\"method\":");
        JSON::string(&mut line, &self.method);
        line.push_str(",\"target\":");
        JSON::string(&mut line, &self.target);
        line.push_str(",\"host\":");
        match &self.host {
            Some(host) => JSON::string(&mut line, host),
            None => line.push_str("null"),
        }
        line.push_str(",\"version\":");
        JSON::string(&mut line, self.version);
        let _ = write!(line, ",\"status\":{}", self.status);
        match self.bytes {
            Some(bytes) => {
                let _ = write!(line, ",\"bytes\":{bytes}");
            }
            None => line.push_str(",\"bytes\":null"),
        }
        let _ = write!(line, ",\"duration\":{:.6}", self.duration);
        line.push_str(",\"upstream\":");
        match &self.upstream {
            Some(upstream) => JSON::string(&mut line, upstream),
            None => line.push_str("null"),
        }
        line.push_str(",\"request_id\":");
        match &self.request_id {
            Some(id) => JSON::string(&mut line, id),
            None => line.push_str("null"),
        }
        line.push_str("}\n");
        line
    }
}
