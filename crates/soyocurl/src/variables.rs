//! `--variable` and `{{name}}` expansion (curl's `src/var.c`).

use crate::parameters::ParameterError;
use soyokaze::codecs::base64::Base64;

/// The variables `--variable` has set, in the order they were set.
#[derive(Clone, Debug, Default)]
pub struct Variables {
    entries: Vec<(String, Vec<u8>)>,
}

impl Variables {
    /// The longest variable name, less one (curl's `MAX_VAR_LEN`).
    pub const MAX_NAME: usize = 128;
    /// The most octets an expansion may produce (curl's
    /// `MAX_EXPAND_CONTENT`).
    pub const MAX_CONTENT: usize = 10_000_000;

    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The content of `name`, if it is set.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.entries.iter().rev().find(|(key, _)| key == name).map(|(_, value)| value.as_slice())
    }

    /// Sets `name`, replacing an earlier value.
    pub fn insert(&mut self, name: &str, content: Vec<u8>) {
        if let Some(entry) = self.entries.iter_mut().find(|(key, _)| key == name) {
            crate::report::Report::note(&format!("Overwriting variable '{}'", name));
            entry.1 = content;
        } else {
            self.entries.push((name.to_string(), content));
        }
    }

    /// Reads one `--variable` argument: `name=content`, `name@file`
    /// (`@-` for standard input), `%NAME` to import an environment variable
    /// (with `=default` or `@file` as a fallback), and an optional byte
    /// range `[start-end]` after the name.
    ///
    /// # Errors
    ///
    /// [`ParameterError::VariableSyntax`] for a malformed range,
    /// [`ParameterError::ExpandError`] for an environment variable that is
    /// not set and has no fallback, [`ParameterError::ReadError`] for a file
    /// that cannot be read.
    pub fn set(&mut self, input: &str) -> Result<(), ParameterError> {
        let (import, line) = match input.strip_prefix('%') {
            Some(rest) => (true, rest),
            None => (false, input),
        };
        let length = line.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
        if length == 0 || length >= Variables::MAX_NAME {
            crate::report::Report::warn(&format!("Bad variable name length ({}), skipping", length));
            return Ok(());
        }
        let name = &line[..length];
        let mut rest = &line[length..];
        let environment = if import { std::env::var_os(name).map(|value| value.to_string_lossy().into_owned()) } else { None };
        let mut range: Option<(usize, usize)> = None;
        if rest.starts_with('[') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            let close = rest.find(']').ok_or(ParameterError::VariableSyntax)?;
            let inner = &rest[1..close];
            let (start, end) = inner.split_once('-').ok_or(ParameterError::VariableSyntax)?;
            let start: usize = start.parse().map_err(|_| ParameterError::VariableSyntax)?;
            let end: usize = if end.is_empty() { usize::MAX } else { end.parse().map_err(|_| ParameterError::VariableSyntax)? };
            if start > end {
                return Err(ParameterError::VariableSyntax);
            }
            range = Some((start, end));
            rest = &rest[close + 1..];
        }
        if import && environment.is_none() && rest.is_empty() {
            crate::report::Report::error(&format!("Variable '{}' import fail, not set", name));
            return Err(ParameterError::ExpandError);
        }
        let content: Vec<u8> = if let Some(value) = environment {
            value.into_bytes()
        } else if let Some(path) = rest.strip_prefix('@') {
            let read = if path == "-" {
                let mut octets = Vec::new();
                std::io::Read::read_to_end(&mut std::io::stdin(), &mut octets).map(|_| octets)
            } else {
                std::fs::read(path)
            };
            match read {
                Ok(octets) => octets,
                Err(error) => {
                    crate::report::Report::error(&format!("Failed to open {}: {}", path, error));
                    return Err(ParameterError::ReadError);
                }
            }
        } else if let Some(value) = rest.strip_prefix('=') {
            value.as_bytes().to_vec()
        } else {
            crate::report::Report::warn(&format!("Bad --variable syntax, skipping: {}", input));
            return Ok(());
        };
        let content = match range {
            Some((start, end)) => {
                if start >= content.len() {
                    Vec::new()
                } else {
                    let last = end.min(content.len() - 1);
                    content[start..=last].to_vec()
                }
            }
            None => content,
        };
        self.insert(name, content);
        Ok(())
    }

    /// Expands every `{{name}}` and `{{name:function:...}}` in `line`;
    /// `\{{` stands for a literal `{{`. Returns `None` when nothing was
    /// replaced. An unset variable expands to nothing.
    ///
    /// The functions, applied left to right, are `trim`, `json` (the text
    /// as the inside of a JSON string), `url` (percent-encoded), `b64` and
    /// `64dec`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ExpandError`] for an unknown function, for a value
    /// holding a NUL octet or not in UTF-8, or for a result longer than
    /// [`Variables::MAX_CONTENT`].
    pub fn expand(&self, line: &str) -> Result<Option<String>, ParameterError> {
        let mut out: Vec<u8> = Vec::new();
        let mut added = false;
        let mut rest = line;
        while let Some(open) = rest.find("{{") {
            if open > 0 && rest.as_bytes()[open - 1] == b'\\' {
                out.extend_from_slice(&rest.as_bytes()[..open - 1]);
                out.extend_from_slice(b"{{");
                added = true;
                rest = &rest[open + 2..];
                continue;
            }
            let Some(close) = rest[open..].find("}}").map(|offset| open + offset) else {
                crate::report::Report::warn(&format!("missing close '}}}}' in '{}'", line));
                break;
            };
            let inside = &rest[open + 2..close];
            let (name, functions) = match inside.find(':') {
                Some(colon) => (&inside[..colon], Some(&inside[colon..])),
                None => (inside, None),
            };
            if name.is_empty() || name.len() >= Variables::MAX_NAME {
                crate::report::Report::warn(&format!("bad variable name length '{}'", line));
                out.extend_from_slice(&rest.as_bytes()[..close + 2]);
            } else if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                crate::report::Report::warn(&format!("bad variable name: {}", name));
                out.extend_from_slice(&rest.as_bytes()[..close + 2]);
            } else {
                out.extend_from_slice(&rest.as_bytes()[..open]);
                let mut value: Vec<u8> = self.get(name).map(<[u8]>::to_vec).unwrap_or_default();
                if let Some(functions) = functions {
                    value = Variables::apply(value, functions)?;
                }
                if value.contains(&0) {
                    crate::report::Report::error("variable contains NUL byte");
                    return Err(ParameterError::ExpandError);
                }
                out.extend_from_slice(&value);
                added = true;
            }
            if out.len() > Variables::MAX_CONTENT {
                return Err(ParameterError::ExpandError);
            }
            rest = &rest[close + 2..];
        }
        if !added {
            return Ok(None);
        }
        out.extend_from_slice(rest.as_bytes());
        let text = String::from_utf8(out).map_err(|_| {
            crate::report::Report::error("variable content is not UTF-8; encode it (:b64 or :url)");
            ParameterError::ExpandError
        })?;
        Ok(Some(text))
    }

    /// Applies a `:function:function` list to a value.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ExpandError`] for an unknown function.
    pub fn apply(mut value: Vec<u8>, functions: &str) -> Result<Vec<u8>, ParameterError> {
        for function in functions.split(':').skip(1) {
            value = match function {
                "trim" => {
                    let start = value.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(value.len());
                    let end = value.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |last| last + 1);
                    value[start..end.max(start)].to_vec()
                }
                "json" => Variables::json(&value).into_bytes(),
                "url" => Variables::url_escape(&value).into_bytes(),
                "b64" => Base64::encode(&value).into_bytes(),
                "64dec" => Base64::decode(&String::from_utf8_lossy(&value)).unwrap_or_else(|_| b"[64dec-fail]".to_vec()),
                _ => {
                    crate::report::Report::error(&format!("unknown variable function in '{}'", functions));
                    return Err(ParameterError::ExpandError);
                }
            };
        }
        Ok(value)
    }

    /// The text as the inside of a JSON string (RFC 8259 §7).
    pub fn json(value: &[u8]) -> String {
        let text = String::from_utf8_lossy(value);
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    /// Percent-encodes every octet but the RFC 3986 unreserved ones, as
    /// `curl_easy_escape` does.
    pub fn url_escape(value: &[u8]) -> String {
        let mut out = String::with_capacity(value.len());
        for &b in value {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }
}
