//! Where a transfer's body goes (`-o`, `-O`, `-J`, `--output-dir`,
//! `--create-dirs`, `--no-clobber`, `-C`, `--out-null`, standard output),
//! and the progress meter.

use crate::failure::Failure;
use std::io::{IsTerminal, Write};
use std::time::Instant;

/// The destination of one transfer's body.
pub enum Sink {
    /// Standard output.
    Stdout(std::io::Stdout),
    /// A file, made when the first octet is written to it.
    File(OutputFile),
    /// Nowhere (`--out-null`, or a HEAD).
    Null,
}

/// A file a body goes to, and how it is to be opened.
///
/// It is opened by the first write, not before: opening truncates, and a
/// response that turns out to have nothing for the file (a 304, a body over
/// `--max-filesize`) must leave what is there alone, as curl does.
pub struct OutputFile {
    /// The file, once it was opened.
    file: Option<std::fs::File>,
    /// The name asked for.
    asked: String,
    /// Its name; numbered by opening it, when `clobber` is off.
    name: String,
    /// How many octets it held when it was opened.
    length: u64,
    /// Whether its directories are made.
    create_dirs: bool,
    /// Whether it is appended to (resuming) rather than truncated.
    append: bool,
    /// Whether an existing file is written over.
    clobber: bool,
    /// The mode it is created with.
    mode: u32,
}

/// A file that was opened for a body, and what it takes to write it again.
#[derive(Clone, Debug)]
pub struct Opened {
    /// The name asked for.
    pub asked: String,
    /// The name it was given.
    pub name: String,
    /// How many octets it held: none, unless it was opened to be appended to.
    pub length: u64,
}

impl Opened {
    /// Takes off the file what was written since it was opened, so that
    /// another attempt does not add to what a failed one left. Nothing is
    /// done to a device, or to a file that is gone.
    ///
    /// # Errors
    ///
    /// [`Failure::WRITE_ERROR`] when it cannot be.
    pub fn restore(&self) -> Result<(), Failure> {
        if !std::fs::metadata(&self.name).is_ok_and(|metadata| metadata.is_file()) {
            return Ok(());
        }
        let truncated = std::fs::OpenOptions::new().write(true).open(&self.name).and_then(|file| file.set_len(self.length));
        truncated.map_err(|error| Failure::new(Failure::WRITE_ERROR, format!("Failed to truncate {}: {}", self.name, error)))
    }
}

impl OutputFile {
    /// Opens the file, unless it is open: created (with its directories when
    /// asked for), truncated or appended to. When `clobber` is off and the
    /// file exists, a number is put after the name (`.1` to `.100`), as curl
    /// does.
    ///
    /// # Errors
    ///
    /// [`Failure::WRITE_ERROR`] when it cannot be created.
    fn open(&mut self) -> Result<&mut std::fs::File, Failure> {
        let file = match self.file.take() {
            Some(file) => file,
            None => {
                let (file, name) = OutputFile::create(&self.name, self.create_dirs, self.append, self.clobber, self.mode)?;
                self.name = name;
                self.length = if self.append { file.metadata().map_or(0, |metadata| metadata.len()) } else { 0 };
                file
            }
        };
        Ok(self.file.insert(file))
    }

    /// The file for `path`, opened, and the name it was given.
    fn create(path: &str, create_dirs: bool, append: bool, clobber: bool, mode: u32) -> Result<(std::fs::File, String), Failure> {
        let fail = |error: std::io::Error, name: &str| Failure::new(Failure::WRITE_ERROR, format!("Failed to open the file {}: {}", name, error));
        if create_dirs
            && let Some(parent) = std::path::Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| Failure::new(Failure::WRITE_ERROR, format!("Failed to create the directory {}: {}", parent.display(), error)))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true);
        if append {
            options.append(true);
        } else {
            options.truncate(true);
        }
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
        if !clobber && !append {
            options.truncate(false).create_new(true);
            match options.open(path) {
                Ok(file) => return Ok((file, path.to_string())),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    for number in 1..=100 {
                        let name = format!("{}.{}", path, number);
                        if let Ok(file) = options.open(&name) {
                            return Ok((file, name));
                        }
                    }
                    return Err(fail(error, path));
                }
                Err(error) => return Err(fail(error, path)),
            }
        }
        options.open(path).map(|file| (file, path.to_string())).map_err(|error| fail(error, path))
    }
}

impl Sink {
    /// The file `path`, to be opened when something is written to it: its
    /// directories made when `create_dirs`, appended to when `append`, given
    /// another name rather than written over unless `clobber`, and created
    /// with mode `mode`.
    pub fn file(path: &str, create_dirs: bool, append: bool, clobber: bool, mode: u32) -> Sink {
        Sink::File(OutputFile { file: None, asked: path.to_string(), name: path.to_string(), length: 0, create_dirs, append, clobber, mode })
    }

    /// The file name, if it is a file, whether or not it was opened.
    pub fn name(&self) -> Option<&str> {
        match self {
            Sink::File(output) => Some(&output.name),
            _ => None,
        }
    }

    /// The file, if it is one that was opened.
    pub fn opened(&self) -> Option<Opened> {
        match self {
            Sink::File(output) if output.file.is_some() => Some(Opened { asked: output.asked.clone(), name: output.name.clone(), length: output.length }),
            _ => None,
        }
    }

    /// Makes the file though nothing was written to it, for a transfer that
    /// succeeded with an empty body.
    ///
    /// # Errors
    ///
    /// [`Failure::WRITE_ERROR`] when it cannot be created.
    pub fn create(&mut self) -> Result<(), Failure> {
        match self {
            Sink::File(output) => output.open().map(|_| ()),
            _ => Ok(()),
        }
    }

    /// Writes octets, opening the file first if it is not yet.
    ///
    /// # Errors
    ///
    /// [`Failure::WRITE_ERROR`].
    pub fn write(&mut self, data: &[u8]) -> Result<(), Failure> {
        let result = match self {
            Sink::Stdout(stdout) => stdout.write_all(data),
            Sink::File(output) => output.open()?.write_all(data),
            Sink::Null => Ok(()),
        };
        result.map_err(|error| Failure::new(Failure::WRITE_ERROR, format!("Failure writing output to destination, passed {} returned {}", data.len(), error)))
    }

    /// Flushes.
    pub fn flush(&mut self) {
        let _ = match self {
            Sink::Stdout(stdout) => stdout.flush(),
            Sink::File(output) => output.file.as_mut().map_or(Ok(()), Write::flush),
            Sink::Null => Ok(()),
        };
    }

    /// The name `-O` takes from a URL path: its last segment, percent
    /// encoding kept as curl keeps it, or `curl_response` (curl 8.24's
    /// fallback) when the path ends in `/`.
    pub fn remote_name(target: &str) -> String {
        let path = target.split('?').next().unwrap_or(target);
        let name = path.rsplit('/').next().unwrap_or("");
        if name.is_empty() || name == "." || name == ".." { Sink::FALLBACK_NAME.to_string() } else { name.to_string() }
    }

    /// The file name `-O` uses for a URL without one.
    pub const FALLBACK_NAME: &'static str = "curl_response";

    /// The file name a `Content-Disposition` field gives (`-J`), its
    /// directory parts dropped so it stays where curl would write it, or
    /// `None`.
    pub fn disposition_name(value: &str) -> Option<String> {
        let lower = value.to_ascii_lowercase();
        let start = lower.find("filename=")?;
        let rest = &value[start + "filename=".len()..];
        let name = if let Some(quoted) = rest.strip_prefix('"') { quoted.split('"').next()? } else { rest.split(';').next()?.trim() };
        let base = name.rsplit(['/', '\\']).next()?;
        if base.is_empty() || base == "." || base == ".." { None } else { Some(base.to_string()) }
    }
}

/// curl's progress meter or `-#` bar on standard error.
pub struct Progress {
    bar: bool,
    enabled: bool,
    started: Instant,
    last: Option<Instant>,
    drawn: bool,
}

impl Progress {
    /// A meter, shown unless `silent` or `off`, and only when the body does
    /// not go to the terminal standard error shares.
    pub fn new(bar: bool, silent: bool, off: bool, to_stdout: bool) -> Progress {
        let terminal = to_stdout && std::io::stdout().is_terminal();
        Progress { bar, enabled: !silent && !off && !terminal, started: Instant::now(), last: None, drawn: false }
    }

    /// Redraws, at most once a second unless `last`.
    pub fn update(&mut self, received: u64, total: Option<u64>, sent: u64, last: bool) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if !last && self.last.is_some_and(|at| now.duration_since(at).as_millis() < 1000) {
            return;
        }
        self.last = Some(now);
        let elapsed = now.duration_since(self.started).as_secs_f64().max(0.001);
        if self.bar {
            let line = match total {
                Some(total) if total > 0 => {
                    let fraction = (received as f64 / total as f64).min(1.0);
                    let width = 70usize;
                    let filled = (fraction * width as f64) as usize;
                    format!("\r{}{} {:5.1}%", "#".repeat(filled), " ".repeat(width - filled), fraction * 100.0)
                }
                _ => format!("\r{}", "#".repeat(((elapsed as usize) % 70) + 1)),
            };
            crate::report::Report::write(line.as_bytes());
        } else {
            if !self.drawn {
                crate::report::Report::write(b"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n");
            }
            let percent = total.filter(|total| *total > 0).map_or(0, |total| (received * 100 / total).min(100));
            let speed = (received as f64 / elapsed) as u64;
            let left = match total {
                Some(total) if speed > 0 && total > received => Progress::clock((total - received) as f64 / speed as f64),
                _ => "--:--:--".to_string(),
            };
            let line = format!(
                "\r{:3} {:>5}  {:3} {:>5}    0 {:>5}  {:>5}  {:>5} {} {} {} {:>5}",
                percent,
                Progress::size(total.unwrap_or(received)),
                percent,
                Progress::size(received),
                Progress::size(sent),
                Progress::size(speed),
                Progress::size(if elapsed > 0.0 { (sent as f64 / elapsed) as u64 } else { 0 }),
                total.map_or("--:--:--".to_string(), |_| Progress::clock(
                    elapsed + if speed > 0 { total.unwrap_or(0).saturating_sub(received) as f64 / speed as f64 } else { 0.0 }
                )),
                Progress::clock(elapsed),
                left,
                Progress::size(speed)
            );
            crate::report::Report::write(line.as_bytes());
        }
        self.drawn = true;
        if last {
            crate::report::Report::write(b"\n");
        }
    }

    /// A size as curl's meter writes it: at most five characters.
    pub fn size(octets: u64) -> String {
        const UNITS: [&str; 6] = ["k", "M", "G", "T", "P", "E"];
        if octets < 100_000 {
            return octets.to_string();
        }
        let mut value = octets as f64 / 1024.0;
        for unit in UNITS {
            if value < 1000.0 {
                return if value < 10.0 { format!("{:.1}{}", value, unit) } else { format!("{:.0}{}", value, unit) };
            }
            value /= 1024.0;
        }
        format!("{:.0}Z", value)
    }

    /// `HH:MM:SS`.
    pub fn clock(seconds: f64) -> String {
        let total = seconds.max(0.0) as u64;
        format!("{:02}:{:02}:{:02}", total / 3600, (total / 60) % 60, total % 60)
    }
}
