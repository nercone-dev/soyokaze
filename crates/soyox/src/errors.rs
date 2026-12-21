//! Errors in a configuration, with where they are.

use std::fmt;

/// A configuration that cannot be used, and why.
///
/// Carries the file, the line when one is known (always for a syntax or
/// type error, and for a semantic error in a listener, upstream, server or
/// route, whose table's line is kept), the key path of what was wrong
/// (`server[1].route[0].proxy.upstream`), and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// The file the configuration came from.
    pub file: String,
    /// The 1-based line, when known.
    pub line: Option<usize>,
    /// The key path of what was wrong; empty for the file as a whole.
    pub path: String,
    /// What was wrong.
    pub message: String,
}

impl ConfigError {
    /// An error about the file as a whole, such as one that cannot be read.
    pub fn file(file: &str, message: impl Into<String>) -> Self {
        Self { file: file.to_owned(), line: None, path: String::new(), message: message.into() }
    }

    /// The 1-based line `offset` (in octets) falls on in `text`.
    pub fn line_of(text: &str, offset: usize) -> usize {
        let end = offset.min(text.len());
        text.as_bytes()[..end].iter().filter(|&&octet| octet == b'\n').count() + 1
    }

    /// A syntax or type error from the TOML reader.
    pub fn syntax(file: &str, text: &str, error: &toml::de::Error) -> Self {
        let line = error.span().map(|span| Self::line_of(text, span.start));
        Self { file: file.to_owned(), line, path: String::new(), message: error.message().trim().to_owned() }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.file)?;
        if let Some(line) = self.line {
            write!(formatter, ":{line}")?;
        }
        if !self.path.is_empty() {
            write!(formatter, ": {}", self.path)?;
        }
        write!(formatter, ": {}", self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Where in a configuration a check is being made: the file, its text (to
/// turn offsets into lines), the line of the nearest table whose position is
/// known, and the key path so far.
///
/// Checks take one and hand [`Place::error`] what was wrong; nested tables
/// take [`Place::key`] or [`Place::table`] of their parent's.
#[derive(Debug, Clone)]
pub struct Place<'a> {
    /// The file.
    pub file: &'a str,
    /// Its text.
    pub text: &'a str,
    /// The line of the nearest enclosing table whose position is known.
    pub line: Option<usize>,
    /// The key path.
    pub path: String,
}

impl<'a> Place<'a> {
    /// The top of `file`.
    pub fn root(file: &'a str, text: &'a str) -> Self {
        Self { file, text, line: None, path: String::new() }
    }

    /// The key `name` under this place.
    pub fn key(&self, name: &str) -> Self {
        let path = if self.path.is_empty() { name.to_owned() } else { format!("{}.{name}", self.path) };
        Self { path, ..self.clone() }
    }

    /// Entry `index` of the array of tables `name` under this place, which
    /// starts at octet `offset` of the file.
    pub fn table(&self, name: &str, index: usize, offset: usize) -> Self {
        let path = if self.path.is_empty() { format!("{name}[{index}]") } else { format!("{}.{name}[{index}]", self.path) };
        Self { path, line: Some(ConfigError::line_of(self.text, offset)), ..self.clone() }
    }

    /// An error at this place.
    pub fn error(&self, message: impl Into<String>) -> ConfigError {
        ConfigError { file: self.file.to_owned(), line: self.line, path: self.path.clone(), message: message.into() }
    }
}
