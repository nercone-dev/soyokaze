//! Reading a curl command line, and curl's config files, into options.
//!
//! The grammar is curl's (`src/tool_getparam.c`, `getparameter` and
//! `parse_args`; `src/tool_parsecfg.c` for config files), so a command line
//! is split here exactly where curl splits it:
//!
//! - `--name`, `--name=value` and `--name value`; `--no-name` turns a
//!   boolean option off, and `--expand-name` expands `{{variables}}` in the
//!   argument first.
//! - `-x`, a run of single letters (`-sSL`), and a letter with its argument
//!   attached (`-ofile`) or in the next word (`-o file`).
//! - `--` ends the options; every later word is a URL.
//! - Anything that does not start with `-` is a URL.
//!
//! Names are matched exactly, never by abbreviation, as curl does.
//!
//! What an option means is not decided here: each one is handed, with its
//! argument, to a [`ParameterSink`].

use crate::options::{ArgumentKind, OptionID, OptionSpec};

/// Why a command line or config file was refused, or why reading it stopped.
///
/// The variants and their texts are curl's `ParameterError` and
/// `param2text`, so a refusal reads the same as curl's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParameterError {
    /// The option is not one curl knows.
    OptionUnknown,
    /// A config file named an option curl does not know.
    ConfigOptionUnknown,
    /// The option needs an argument and none was given.
    RequiresParameter,
    /// The option was used in a way it cannot be.
    BadUse,
    /// A config file gave an argument to an option that takes none.
    GotExtraParameter,
    /// The argument is not a number.
    BadNumeric,
    /// The argument is a negative number.
    NegativeNumeric,
    /// The option asks for something this build cannot do.
    Unsupported,
    /// A protocol named is not one this build speaks.
    UnsupportedProtocol,
    /// `--no-` was put before an option that is not a boolean.
    NoPrefix,
    /// The number is too large.
    NumberTooLarge,
    /// `--continue-at -` and `--remote-header-name` together.
    ContinueAtWithRemoteHeaderName,
    /// A file named on the command line could not be read.
    ReadError,
    /// `{{variable}}` expansion failed.
    ExpandError,
    /// An empty argument where one with content is needed.
    BlankString,
    /// A `--variable` argument is malformed.
    VariableSyntax,
    /// Config files include one another too deeply.
    Recursion,
    /// `--help`, with the category asked for, if any. Not a failure.
    HelpRequested(Option<String>),
    /// `--manual`. Not a failure.
    ManualRequested,
    /// `--version`. Not a failure.
    VersionRequested,
    /// `--engine list`. Not a failure.
    EnginesRequested,
    /// `--dump-ca-embed`. Not a failure.
    CAEmbedRequested,
}

impl ParameterError {
    /// The text curl prints after `option NAME: `.
    pub fn reason(&self) -> &'static str {
        match self {
            ParameterError::OptionUnknown => "is unknown",
            ParameterError::ConfigOptionUnknown => "found an unknown config option",
            ParameterError::RequiresParameter => "requires parameter",
            ParameterError::BadUse => "is badly used here",
            ParameterError::GotExtraParameter => "had unsupported trailing garbage",
            ParameterError::BadNumeric => "expected a proper numerical parameter",
            ParameterError::NegativeNumeric => "expected a positive numerical parameter",
            ParameterError::Unsupported => "the installed libcurl version does not support this",
            ParameterError::UnsupportedProtocol => "a specified protocol is unsupported by libcurl",
            ParameterError::NoPrefix => "the given option cannot be reversed with a --no- prefix",
            ParameterError::NumberTooLarge => "too large number",
            ParameterError::ContinueAtWithRemoteHeaderName => "--continue-at and --remote-header-name cannot be combined",
            ParameterError::ReadError => "error encountered when reading a file",
            ParameterError::ExpandError => "variable expansion failure",
            ParameterError::BlankString => "blank argument where content is expected",
            ParameterError::VariableSyntax => "syntax error in --variable argument",
            ParameterError::Recursion => "config file recursion level reached",
            ParameterError::HelpRequested(_)
            | ParameterError::ManualRequested
            | ParameterError::VersionRequested
            | ParameterError::EnginesRequested
            | ParameterError::CAEmbedRequested => "",
        }
    }

    /// Whether this ends reading without being a failure: the user asked
    /// for help, the manual or the version.
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            ParameterError::HelpRequested(_)
                | ParameterError::ManualRequested
                | ParameterError::VersionRequested
                | ParameterError::EnginesRequested
                | ParameterError::CAEmbedRequested
        )
    }

    /// The exit status curl ends with for this error (`tool_operate.c`):
    /// `CURLE_NOT_BUILT_IN` (4) for what this build cannot do,
    /// `CURLE_UNSUPPORTED_PROTOCOL` (1) for a protocol it does not speak,
    /// `CURLE_READ_ERROR` (26) for a file it could not read, zero for a
    /// request, and `CURLE_FAILED_INIT` (2) for everything else.
    pub fn exit_code(&self) -> u8 {
        match self {
            ParameterError::Unsupported => 4,
            ParameterError::UnsupportedProtocol => 1,
            ParameterError::ReadError => 26,
            error if error.is_request() => 0,
            _ => 2,
        }
    }
}

/// What a parsed option is handed to.
pub trait ParameterSink {
    /// Applies one option.
    ///
    /// `argument` is the option's argument when its kind takes one (already
    /// expanded when `--expand-` asked for it), and `enabled` is false for
    /// `--no-NAME` and for the single letter of a negative option. `depth`
    /// is how many more config files may be included from here; reading one
    /// through [`ConfigFile::read`] passes it on, less one.
    ///
    /// # Errors
    ///
    /// Why the option was refused, or a request such as
    /// [`ParameterError::HelpRequested`] that stops the reading.
    fn apply(&mut self, option: &'static OptionSpec, argument: Option<String>, enabled: bool, depth: usize) -> Result<(), ParameterError>;

    /// Expands `{{name}}` references in `text`, or `None` when it has none.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ExpandError`] for a reference that cannot be
    /// expanded.
    fn expand(&self, text: &str) -> Result<Option<String>, ParameterError>;

    /// Called once a config file or the command line has been read, so
    /// checks that look at the options together can run.
    ///
    /// # Errors
    ///
    /// Why the combination is refused.
    fn finish(&mut self) -> Result<(), ParameterError> {
        Ok(())
    }
}

/// A refusal, with the word of the command line or config line it was
/// found in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterFailure {
    /// Why.
    pub error: ParameterError,
    /// The word that was refused (`--foo`, `-x`), if there is one to name.
    pub option: Option<String>,
}

impl ParameterFailure {
    /// The message curl prints for it, without the `curl: ` prefix: `option
    /// --foo: is unknown`, or just the reason.
    pub fn message(&self) -> String {
        match &self.option {
            Some(option) if option != ":" => format!("option {}: {}", option, self.error.reason()),
            _ => self.error.reason().to_string(),
        }
    }
}

/// The command line reader.
pub struct Parameters;

impl Parameters {
    /// How deeply config files may include one another (curl's
    /// `CONFIG_MAX_LEVELS`).
    pub const MAX_CONFIG_DEPTH: usize = 5;

    /// Reads every word of a command line (without the program name) into
    /// `sink`, as curl's `parse_args` does.
    ///
    /// # Errors
    ///
    /// The first refusal, with the word it was found in.
    pub fn parse(words: &[String], sink: &mut dyn ParameterSink) -> Result<(), ParameterFailure> {
        let mut options = true;
        let mut index = 0;
        while index < words.len() {
            let word = &words[index];
            if options && word.starts_with('-') {
                if word == "--" {
                    options = false;
                } else {
                    let next = words.get(index + 1).map(String::as_str);
                    match Parameters::parameter(word, next, sink, Parameters::MAX_CONFIG_DEPTH) {
                        Ok(true) => index += 1,
                        Ok(false) => {}
                        Err(error) => return Err(ParameterFailure { error, option: Some(word.clone()) }),
                    }
                }
            } else if let Err(error) = sink.apply(Parameters::url_option(), Some(word.clone()), true, Parameters::MAX_CONFIG_DEPTH) {
                return Err(ParameterFailure { error, option: Some(word.clone()) });
            }
            index += 1;
        }
        sink.finish().map_err(|error| ParameterFailure { error, option: None })
    }

    /// The `--url` option, which every word that is not an option is.
    pub fn url_option() -> &'static OptionSpec {
        match OptionSpec::long("url") {
            Some(spec) => spec,
            None => unreachable!("the option table lists --url"),
        }
    }

    /// Reads one word of options (`flag`), taking its argument from `next`
    /// if it needs one and none is attached. Returns whether `next` was
    /// used.
    ///
    /// A `flag` that does not start with a dash is read as a long name, as
    /// a config file writes it.
    ///
    /// # Errors
    ///
    /// Why the word was refused.
    pub fn parameter(flag: &str, next: Option<&str>, sink: &mut dyn ParameterSink, depth: usize) -> Result<bool, ParameterError> {
        let long = !flag.starts_with('-') || flag.starts_with("--");
        if long {
            return Parameters::long(flag, next, sink, depth);
        }
        let letters: Vec<char> = flag[1..].chars().collect();
        if letters.is_empty() {
            return Err(ParameterError::OptionUnknown);
        }
        let mut position = 0;
        while position < letters.len() {
            let spec = OptionSpec::short(letters[position]).ok_or(ParameterError::OptionUnknown)?;
            let enabled = !spec.negative;
            if spec.kind.takes_argument() {
                let attached: String = letters[position + 1..].iter().collect();
                if !attached.is_empty() {
                    Parameters::deliver(spec, Some(attached), true, sink, depth)?;
                    return Ok(false);
                }
                if spec.id == OptionID::Help {
                    return Err(ParameterError::HelpRequested(next.filter(|text| !text.is_empty()).map(str::to_string)));
                }
                let argument = next.ok_or(ParameterError::RequiresParameter)?;
                Parameters::deliver(spec, Some(argument.to_string()), true, sink, depth)?;
                return Ok(true);
            }
            Parameters::deliver(spec, None, enabled, sink, depth)?;
            position += 1;
        }
        Ok(false)
    }

    /// Reads a long option word: `--name`, `--name=value`, `--no-name`,
    /// `--expand-name`, or `name` from a config file.
    fn long(flag: &str, next: Option<&str>, sink: &mut dyn ParameterSink, depth: usize) -> Result<bool, ParameterError> {
        let mut word = flag.strip_prefix("--").unwrap_or(flag);
        let mut enabled = true;
        let mut negated = false;
        let mut expand = false;
        if let Some(rest) = word.strip_prefix("no-") {
            word = rest;
            enabled = false;
            negated = true;
        } else if let Some(rest) = word.strip_prefix("expand-") {
            word = rest;
            expand = true;
        }
        let (name, attached) = match word.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (word, None),
        };
        let spec = OptionSpec::long(name).ok_or(ParameterError::OptionUnknown)?;
        if negated && spec.kind != ArgumentKind::Bool {
            return Err(ParameterError::NoPrefix);
        }
        let (argument, used) = match attached {
            Some(value) => (Some(value), false),
            None => (next, true),
        };
        if !spec.kind.takes_argument() {
            if expand {
                return Err(ParameterError::ExpandError);
            }
            Parameters::deliver(spec, None, enabled, sink, depth)?;
            return Ok(false);
        }
        if spec.id == OptionID::Help {
            return Err(ParameterError::HelpRequested(argument.filter(|text| !text.is_empty()).map(str::to_string)));
        }
        let argument = argument.ok_or(ParameterError::RequiresParameter)?;
        let argument = if expand {
            match sink.expand(argument)? {
                Some(expanded) => expanded,
                None => argument.to_string(),
            }
        } else {
            argument.to_string()
        };
        Parameters::deliver(spec, Some(argument), true, sink, depth)?;
        Ok(used)
    }

    /// Hands one option to the sink, after the checks every option gets.
    fn deliver(spec: &'static OptionSpec, argument: Option<String>, enabled: bool, sink: &mut dyn ParameterSink, depth: usize) -> Result<(), ParameterError> {
        if let Some(text) = &argument
            && spec.kind == ArgumentKind::File
            && text.len() > 1
            && text.starts_with('-')
        {
            crate::report::Report::warn(&format!("The filename argument '{}' looks like a flag.", text));
        }
        if spec.deprecated {
            crate::report::Report::warn(&format!("--{} is deprecated and has no function anymore", spec.name));
            return Ok(());
        }
        sink.apply(spec, argument, enabled, depth)
    }
}

/// A curl config file (`-K`, `--config`, and `.curlrc`).
///
/// One option per line: a long name with or without its dashes, then its
/// argument after blanks, `=` or `:` (the separators only for a name
/// without dashes). An argument in double quotes may hold blanks and the
/// escapes `\t`, `\n`, `\r`, `\v` and `\\`; one without quotes ends at the
/// first blank. A line whose first non-blank is `#` is a comment.
pub struct ConfigFile;

impl ConfigFile {
    /// The longest line curl reads (`MAX_CONFIG_LINE_LENGTH`).
    pub const MAX_LINE: usize = 10 * 1024 * 1024;

    /// Reads the config file at `path` (`-` is standard input) into `sink`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`] if it cannot be read,
    /// [`ParameterError::Recursion`] past [`Parameters::MAX_CONFIG_DEPTH`],
    /// and any refusal of an option in it (an unknown name becomes
    /// [`ParameterError::ConfigOptionUnknown`]). Each refusal is reported
    /// with its file and line.
    pub fn read(path: &str, sink: &mut dyn ParameterSink, depth: usize) -> Result<(), ParameterError> {
        let Some(depth) = depth.checked_sub(1) else {
            crate::report::Report::error(&format!("Max config file recursion level reached ({})", Parameters::MAX_CONFIG_DEPTH));
            return Err(ParameterError::BadUse);
        };
        let (reader, display): (Box<dyn std::io::BufRead>, String) = if path == "-" {
            (Box::new(std::io::BufReader::new(std::io::stdin())), "<stdin>".to_string())
        } else {
            match std::fs::File::open(path) {
                Ok(file) => (Box::new(std::io::BufReader::new(file)), path.to_string()),
                Err(_) => {
                    crate::report::Report::error(&format!("cannot read config from '{}'", path));
                    return Err(ParameterError::ReadError);
                }
            }
        };
        ConfigFile::read_lines(reader, &display, sink, depth)
    }

    /// Reads config lines from `reader`, one at a time and each at most
    /// [`ConfigFile::MAX_LINE`] octets, so a file without line ends (or a
    /// device that never ends) cannot fill memory. A NUL octet ends a line
    /// there, and a line that starts with one ends the file, as `fgets`
    /// and `strlen` do in curl.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`] for a line over the limit or not in
    /// UTF-8, or a read that fails, and as [`ConfigFile::parse`].
    pub fn read_lines(mut reader: Box<dyn std::io::BufRead>, display: &str, sink: &mut dyn ParameterSink, depth: usize) -> Result<(), ParameterError> {
        let mut number = 0;
        let mut line: Vec<u8> = Vec::new();
        loop {
            line.clear();
            let read = std::io::BufRead::read_until(&mut std::io::Read::take(&mut reader, ConfigFile::MAX_LINE as u64 + 1), b'\n', &mut line);
            match read {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(_) => {
                    crate::report::Report::error(&format!("cannot read config from '{}'", display));
                    return Err(ParameterError::ReadError);
                }
            }
            if let Some(nul) = line.iter().position(|b| *b == 0) {
                if nul == 0 {
                    return Ok(());
                }
                line.truncate(nul);
            } else if line.len() > ConfigFile::MAX_LINE {
                crate::report::Report::error(&format!("{}:{} line too long", display, number + 1));
                return Err(ParameterError::ReadError);
            }
            number += 1;
            match std::str::from_utf8(&line) {
                Ok(text) => ConfigFile::parse_line(text.trim_end_matches('\n'), display, number, sink, depth)?,
                Err(_) if line.trim_ascii_start().starts_with(b"#") => {}
                // Replacing what is not text would be to do something else
                // than the file says.
                Err(_) => {
                    crate::report::Report::error(&format!("{}:{} is not UTF-8", display, number));
                    return Err(ParameterError::ReadError);
                }
            }
        }
    }

    /// Reads config file text, naming it `display` in messages.
    ///
    /// # Errors
    ///
    /// As [`ConfigFile::read`].
    pub fn parse(text: &str, display: &str, sink: &mut dyn ParameterSink, depth: usize) -> Result<(), ParameterError> {
        for (index, raw) in text.split('\n').enumerate() {
            if raw.len() > ConfigFile::MAX_LINE {
                return Err(ParameterError::ReadError);
            }
            ConfigFile::parse_line(raw, display, index + 1, sink, depth)?;
        }
        Ok(())
    }

    /// Reads one config line.
    ///
    /// # Errors
    ///
    /// The option's refusal, reported with its file and line; an unknown
    /// name becomes [`ParameterError::ConfigOptionUnknown`].
    pub fn parse_line(raw: &str, display: &str, number: usize, sink: &mut dyn ParameterSink, depth: usize) -> Result<(), ParameterError> {
        let line = raw.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let dashed = line.starts_with('-');
        let end = line.find(|c: char| c.is_ascii_whitespace() || (!dashed && (c == '=' || c == ':'))).unwrap_or(line.len());
        let option = &line[..end];
        let rest = &line[end..];
        let argument = ConfigFile::argument(rest, dashed, display, number, option);
        let result = Parameters::parameter(option, argument.as_deref(), sink, depth);
        let result = match result {
            Ok(used) if !used && argument.as_deref().is_some_and(|text| !text.is_empty()) => Err(ParameterError::GotExtraParameter),
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if error.is_request() {
                return Err(error);
            }
            crate::report::Report::error(&format!("{}:{} config file option '{}' {}", display, number, option, error.reason()));
            return Err(if error == ParameterError::OptionUnknown { ParameterError::ConfigOptionUnknown } else { error });
        }
        Ok(())
    }

    /// The argument part of a config line, after the option's name: `None`
    /// for nothing, unquoted.
    pub fn argument(rest: &str, dashed: bool, display: &str, number: usize, option: &str) -> Option<String> {
        let rest = rest.trim_start_matches(|c: char| c == ' ' || c == '\t' || (!dashed && (c == '=' || c == ':')));
        if let Some(quoted) = rest.strip_prefix('"') {
            return Some(ConfigFile::unquote(quoted));
        }
        if rest.starts_with('\'') {
            crate::report::Report::warn(&format!(
                "{}:{} Option '{}' uses argument with leading single quote. It is probably a mistake. Consider double quotes.",
                display, number, option
            ));
        }
        let end = rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len());
        let value = &rest[..end];
        let after = rest[end..].trim_start_matches([' ', '\t']);
        if !after.is_empty() && !after.starts_with(['\r', '\n', '#']) {
            crate::report::Report::warn(&format!(
                "{}:{} Option '{}' uses argument with unquoted whitespace. This may cause side-effects. Consider double quotes.",
                display, number, option
            ));
        }
        if value.is_empty() { None } else { Some(value.to_string()) }
    }

    /// Undoes the backslash escapes of a double-quoted argument, up to its
    /// closing quote.
    pub fn unquote(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut characters = text.chars();
        while let Some(c) = characters.next() {
            match c {
                '"' => break,
                '\\' => match characters.next() {
                    None => break,
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('v') => out.push('\u{0b}'),
                    Some(other) => out.push(other),
                },
                other => out.push(other),
            }
        }
        out
    }

    /// Where curl looks for the default config file: `$CURL_HOME/.curlrc`,
    /// `$XDG_CONFIG_HOME/curlrc`, then `$HOME/.curlrc` (`findfile` in
    /// `tool_findfile.c`, Unix order).
    pub fn default_path() -> Option<std::path::PathBuf> {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(home) = std::env::var_os("CURL_HOME").filter(|value| !value.is_empty()) {
            candidates.push(std::path::Path::new(&home).join(".curlrc"));
        }
        if let Some(home) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            candidates.push(std::path::Path::new(&home).join("curlrc"));
            candidates.push(std::path::Path::new(&home).join(".curlrc"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
            candidates.push(std::path::Path::new(&home).join(".curlrc"));
        }
        candidates.into_iter().find(|path| path.is_file())
    }
}
