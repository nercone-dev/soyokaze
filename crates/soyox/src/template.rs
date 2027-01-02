//! A small template language for redirect targets and `try_files` entries.
//!
//! A template is literal text with variables in it: `$name` or `${name}`,
//! and `$$` for a literal `$`. The variables are a fixed list
//! ([`Variable`]); an unknown name, a `$` followed by nothing usable, or an
//! unclosed `${` is an error when the configuration is loaded. There are no
//! conditions, functions or loops, so a template can only ever produce text
//! made of its literals and the values of its variables.

use std::fmt::Write;

/// A value a template can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variable {
    /// `https` or `http`, as the client reached soyox.
    Scheme,
    /// The request's host, without a port, lowercased.
    Host,
    /// The port the request's host named, or the scheme's default.
    Port,
    /// The path and query as they were received.
    RequestURI,
    /// The path as it was received, without the query.
    Path,
    /// The query, without the `?`; empty when there is none.
    Query,
    /// `?` followed by the query when there is one; empty otherwise.
    IsArgs,
    /// The client's address.
    RemoteAddr,
    /// The request's ID.
    RequestID,
    /// The path with the route's prefix taken off, when the route has one.
    Rest,
}

impl Variable {
    /// Every variable with its name.
    pub const ALL: [(&'static str, Self); 10] = [
        ("scheme", Self::Scheme),
        ("host", Self::Host),
        ("port", Self::Port),
        ("request_uri", Self::RequestURI),
        ("path", Self::Path),
        ("query", Self::Query),
        ("is_args", Self::IsArgs),
        ("remote_addr", Self::RemoteAddr),
        ("request_id", Self::RequestID),
        ("rest", Self::Rest),
    ];

    /// The variable called `name`.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(known, _)| *known == name).map(|(_, variable)| *variable)
    }
}

/// One piece of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text copied as it is.
    Literal(String),
    /// A variable's value.
    Variable(Variable),
}

/// The values a template is filled in with.
#[derive(Debug, Clone, Default)]
pub struct Values<'a> {
    /// See [`Variable::Scheme`].
    pub scheme: &'a str,
    /// See [`Variable::Host`].
    pub host: &'a str,
    /// See [`Variable::Port`].
    pub port: u16,
    /// See [`Variable::Path`].
    pub path: &'a str,
    /// See [`Variable::Query`]; `None` when there is none.
    pub query: Option<&'a str>,
    /// See [`Variable::RemoteAddr`].
    pub remote_addr: Option<std::net::IpAddr>,
    /// See [`Variable::RequestID`].
    pub request_id: &'a str,
    /// See [`Variable::Rest`].
    pub rest: &'a str,
}

/// A template, read once and filled in per request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
}

impl Template {
    /// Reads a template.
    ///
    /// # Errors
    ///
    /// Returns a message for an unknown variable, a lone `$`, or an unclosed
    /// `${`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = text;

        while let Some(index) = rest.find('$') {
            literal.push_str(&rest[..index]);
            rest = &rest[index + 1..];

            if let Some(after) = rest.strip_prefix('$') {
                literal.push('$');
                rest = after;
                continue;
            }

            let (name, after) = match rest.strip_prefix('{') {
                Some(braced) => {
                    let end = braced.find('}').ok_or_else(|| format!("{text:?}: `${{` is not closed"))?;
                    (&braced[..end], &braced[end + 1..])
                }
                None => {
                    let end = rest.find(|character: char| !(character.is_ascii_alphanumeric() || character == '_')).unwrap_or(rest.len());
                    (&rest[..end], &rest[end..])
                }
            };

            if name.is_empty() {
                return Err(format!("{text:?}: `$` names no variable; write `$$` for a dollar sign"));
            }
            let variable = Variable::named(name).ok_or_else(|| {
                let known: Vec<&str> = Variable::ALL.iter().map(|(name, _)| *name).collect();
                format!("{text:?}: unknown variable `{name}` (known: {})", known.join(", "))
            })?;

            if !literal.is_empty() {
                parts.push(Part::Literal(std::mem::take(&mut literal)));
            }
            parts.push(Part::Variable(variable));
            rest = after;
        }

        literal.push_str(rest);
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }

        Ok(Self { parts })
    }

    /// Checks that this template can be a field's value: that none of its
    /// literals holds a control character, which no connection would send.
    /// The variables never do, since they come from a request that was read.
    ///
    /// # Errors
    ///
    /// Returns a message showing the literal that does.
    pub fn check_field(&self) -> Result<(), String> {
        for part in &self.parts {
            if let Part::Literal(text) = part
                && text.chars().any(char::is_control)
            {
                return Err(format!("{text:?} holds a control character"));
            }
        }
        Ok(())
    }

    /// The pieces of this template.
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Whether this template names `variable`.
    pub fn uses(&self, variable: Variable) -> bool {
        self.parts.contains(&Part::Variable(variable))
    }

    /// This template filled in with `values`.
    pub fn render(&self, values: &Values<'_>) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Literal(text) => out.push_str(text),
                Part::Variable(variable) => Self::write_value(&mut out, *variable, values),
            }
        }
        out
    }

    /// Appends the value of `variable` to `out`.
    pub fn write_value(out: &mut String, variable: Variable, values: &Values<'_>) {
        match variable {
            Variable::Scheme => out.push_str(values.scheme),
            Variable::Host => out.push_str(values.host),
            Variable::Port => {
                let _ = write!(out, "{}", values.port);
            }
            Variable::RequestURI => {
                out.push_str(values.path);
                if let Some(query) = values.query {
                    out.push('?');
                    out.push_str(query);
                }
            }
            Variable::Path => out.push_str(values.path),
            Variable::Query => out.push_str(values.query.unwrap_or("")),
            Variable::IsArgs => {
                if values.query.is_some() {
                    out.push('?');
                }
            }
            Variable::RemoteAddr => {
                if let Some(address) = values.remote_addr {
                    let _ = write!(out, "{address}");
                }
            }
            Variable::RequestID => out.push_str(values.request_id),
            Variable::Rest => out.push_str(values.rest),
        }
    }
}
