//! Messages to the user: warnings, errors and verbose output.
//!
//! Everything goes to standard error, or to the file `--stderr` names.
//! Warnings and notes are dropped under `--silent`, as curl drops them;
//! errors are dropped under `--silent` unless `--show-error` is given.

use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Where messages go and which are shown.
pub struct Report;

/// What [`Report`] keeps for the whole process: messages are written from
/// every part of the program, so the destination and the `-s`/`-S`
/// settings are one shared state.
pub struct ReportState {
    /// The file `--stderr` named, or `None` for standard error.
    pub destination: Mutex<Option<std::fs::File>>,
    /// `--silent`.
    pub silent: AtomicBool,
    /// `--show-error`.
    pub show_error: AtomicBool,
}

impl Report {
    /// The process's report state.
    pub fn state() -> &'static ReportState {
        static STATE: ReportState = ReportState { destination: Mutex::new(None), silent: AtomicBool::new(false), show_error: AtomicBool::new(false) };
        &STATE
    }

    /// The prefix of every error line, as curl prints `curl: `.
    pub const PROGRAM: &'static str = "soyocurl";

    /// Sends messages to `path` instead of standard error; `-` restores
    /// standard error.
    ///
    /// # Errors
    ///
    /// The file could not be created.
    pub fn redirect(path: &str) -> std::io::Result<()> {
        let file = if path == "-" { None } else { Some(std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(path)?) };
        *Report::state().destination.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = file;
        Ok(())
    }

    /// Sets `--silent` and `--show-error`.
    pub fn configure(silent: bool, show_error: bool) {
        Report::state().silent.store(silent, Ordering::Relaxed);
        Report::state().show_error.store(show_error, Ordering::Relaxed);
    }

    /// Whether `--silent` is on.
    pub fn silent() -> bool {
        Report::state().silent.load(Ordering::Relaxed)
    }

    /// Writes `text` as it is.
    pub fn write(text: &[u8]) {
        let mut destination = Report::state().destination.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = match destination.as_mut() {
            Some(file) => file.write_all(text).and_then(|()| file.flush()),
            None => {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(text).and_then(|()| stderr.flush())
            }
        };
    }

    /// A warning, unless silent: `Warning: TEXT`.
    pub fn warn(text: &str) {
        if !Report::silent() {
            Report::write(format!("Warning: {}\n", text).as_bytes());
        }
    }

    /// A note, unless silent: `Note: TEXT`.
    pub fn note(text: &str) {
        if !Report::silent() {
            Report::write(format!("Note: {}\n", text).as_bytes());
        }
    }

    /// An error, unless silent without `--show-error`: `soyocurl: TEXT`.
    pub fn error(text: &str) {
        if !Report::silent() || Report::state().show_error.load(Ordering::Relaxed) {
            Report::write(format!("{}: {}\n", Report::PROGRAM, text).as_bytes());
        }
    }

    /// The hint curl prints after a refused command line.
    pub fn usage_hint() {
        Report::error(&format!("try '{} --help' or '{} --manual' for more information", Report::PROGRAM, Report::PROGRAM));
    }
}
