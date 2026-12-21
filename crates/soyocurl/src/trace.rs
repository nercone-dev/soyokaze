//! `-v`, `--trace` and `--trace-ascii`: what a transfer tells of itself.
//!
//! `-v` writes informational lines (`* `), the request head sent (`> `) and
//! the response head received (`< `) to standard error, as curl does.
//! `--trace FILE` writes every event with a hex and text dump of the data,
//! and `--trace-ascii FILE` the same with text only; `-` is standard
//! output. `--trace-time` puts the time before each line and
//! `--trace-ids` the transfer and connection numbers.

use crate::operation::{Global, TraceKind};
use std::io::Write;
use std::sync::Mutex;

/// Where trace output goes and how it looks.
pub struct Trace {
    verbose: bool,
    kind: Option<TraceKind>,
    file: Mutex<Option<Box<dyn Write + Send>>>,
    time: bool,
    ids: bool,
}

/// What a piece of traced data is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceEvent {
    /// An informational line.
    Text,
    /// The request head.
    HeaderOut,
    /// The response head.
    HeaderIn,
    /// Request content.
    DataOut,
    /// Response content.
    DataIn,
}

impl TraceEvent {
    /// The label `--trace` gives it.
    pub fn label(self) -> &'static str {
        match self {
            TraceEvent::Text => "Info",
            TraceEvent::HeaderOut => "Send header",
            TraceEvent::HeaderIn => "Recv header",
            TraceEvent::DataOut => "Send data",
            TraceEvent::DataIn => "Recv data",
        }
    }
}

impl Trace {
    /// A trace as the global options ask for.
    pub fn new(global: &Global) -> Trace {
        let (kind, file): (Option<TraceKind>, Option<Box<dyn Write + Send>>) = match &global.trace {
            Some((path, kind)) => {
                let writer: Option<Box<dyn Write + Send>> = if path == "-" {
                    Some(Box::new(std::io::stdout()))
                } else if path == "%" {
                    Some(Box::new(crate::writeout::ReportWriter))
                } else {
                    match std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(path) {
                        Ok(file) => Some(Box::new(file)),
                        Err(_) => {
                            crate::report::Report::warn(&format!("Failed to create/open output file {}", path));
                            None
                        }
                    }
                };
                (Some(*kind), writer)
            }
            None => (None, None),
        };
        Trace { verbose: global.verbose, kind, file: Mutex::new(file), time: global.trace_time, ids: global.trace_ids }
    }

    /// A trace that writes nothing.
    pub fn none() -> Trace {
        Trace { verbose: false, kind: None, file: Mutex::new(None), time: false, ids: false }
    }

    /// Whether anything is traced.
    pub fn active(&self) -> bool {
        self.verbose || self.kind.is_some()
    }

    /// Whether `-v` is on.
    pub fn verbose(&self) -> bool {
        self.verbose
    }

    /// The prefix `--trace-time` and `--trace-ids` ask for.
    fn prefix(&self, transfer: u64, connection: Option<u64>) -> String {
        let mut prefix = String::new();
        if self.time {
            let now = std::time::SystemTime::now();
            prefix.push_str(&crate::writeout::WriteOut::time("%H:%M:%S.%f ", now));
        }
        if self.ids {
            match connection {
                Some(connection) => prefix.push_str(&format!("[{}-{}] ", transfer, connection)),
                None => prefix.push_str(&format!("[{}-x] ", transfer)),
            }
        }
        prefix
    }

    /// Traces one event.
    pub fn event(&self, event: TraceEvent, data: &[u8], transfer: u64, connection: Option<u64>) {
        if self.verbose {
            let prefix = self.prefix(transfer, connection);
            let marker = match event {
                TraceEvent::Text => Some("* "),
                TraceEvent::HeaderOut => Some("> "),
                TraceEvent::HeaderIn => Some("< "),
                TraceEvent::DataOut | TraceEvent::DataIn => None,
            };
            if let Some(marker) = marker {
                let text = String::from_utf8_lossy(data);
                let mut out = String::new();
                for line in text.split_inclusive('\n') {
                    out.push_str(&prefix);
                    out.push_str(marker);
                    out.push_str(line.trim_end_matches(['\r', '\n']));
                    out.push('\n');
                }
                crate::report::Report::write(out.as_bytes());
            }
        }
        if let Some(kind) = self.kind {
            let mut file = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(writer) = file.as_mut() {
                let prefix = self.prefix(transfer, connection);
                let mut out = String::new();
                if event == TraceEvent::Text {
                    out.push_str(&format!("{}== Info: {}", prefix, String::from_utf8_lossy(data)));
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!("{}=> {}, {} bytes (0x{:x})\n", prefix, event.label(), data.len(), data.len()));
                    out.push_str(&Trace::dump(data, kind == TraceKind::ASCII));
                }
                let _ = writer.write_all(out.as_bytes());
                let _ = writer.flush();
            }
        }
    }

    /// An informational line.
    pub fn info(&self, text: &str, transfer: u64, connection: Option<u64>) {
        if self.active() {
            self.event(TraceEvent::Text, text.as_bytes(), transfer, connection);
        }
    }

    /// The dump `--trace` writes: offsets, hex (unless `ascii`) and text,
    /// with `.` for octets that are not printable.
    pub fn dump(data: &[u8], ascii: bool) -> String {
        let width = if ascii { 0x40 } else { 0x10 };
        let mut out = String::new();
        for (index, line) in data.chunks(width).enumerate() {
            out.push_str(&format!("{:04x}: ", index * width));
            if !ascii {
                for position in 0..width {
                    match line.get(position) {
                        Some(byte) => out.push_str(&format!("{:02x} ", byte)),
                        None => out.push_str("   "),
                    }
                }
            }
            for &byte in line {
                out.push(if (0x20..0x7f).contains(&byte) { byte as char } else { '.' });
            }
            out.push('\n');
        }
        out
    }
}
