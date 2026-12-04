//! `Sec-WebSocket-Extensions`: the field a WebSocket handshake negotiates
//! extensions in (RFC 6455 §9.1).
//!
//! Only the grammar lives here. What an extension's parameters mean is the
//! extension's business; [`super::deflate`] reads the one this crate speaks.

use crate::versions::h1::Octets;

/// One element of a `Sec-WebSocket-Extensions` list: an extension's name and
/// the parameters it was given, in order.
///
/// ```text
/// extension       = extension-token *( ";" extension-param )
/// extension-param = token [ "=" (token | quoted-string) ]
/// ```
///
/// A parameter written as a quoted-string is held unquoted, and must still be
/// a token once unquoted (RFC 6455 §9.1), so every name and value here is a
/// token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// The extension's name.
    pub name: String,
    /// Its parameters, each a name and, when one was given, a value.
    pub params: Vec<(String, Option<String>)>,
}

impl Extension {
    /// An extension with no parameters.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), params: Vec::new() }
    }

    /// Adds a parameter, with a value or without one.
    pub fn with(mut self, name: impl Into<String>, value: Option<String>) -> Self {
        self.params.push((name.into(), value));
        self
    }

    /// Reads every element of the `Sec-WebSocket-Extensions` fields given,
    /// in order, which is the order of preference (RFC 6455 §9.1).
    ///
    /// Empty list elements are skipped, as RFC 9110 §5.6.1 has a recipient do.
    /// Returns `None` when any field breaks the grammar, a value that is not a
    /// token once unquoted included.
    pub fn parse_list<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<Self>> {
        let mut list = Vec::new();

        for value in values {
            let mut cursor = Cursor { data: value, at: 0 };

            loop {
                cursor.skip_whitespace();
                match cursor.peek() {
                    None => break,
                    Some(b',') => {
                        cursor.at += 1;
                        continue;
                    }
                    Some(_) => {}
                }

                let mut extension = Self::new(cursor.token()?);

                loop {
                    cursor.skip_whitespace();
                    match cursor.peek() {
                        None => break,
                        Some(b',') => {
                            cursor.at += 1;
                            break;
                        }
                        Some(b';') => cursor.at += 1,
                        Some(_) => return None,
                    }

                    cursor.skip_whitespace();
                    let name = cursor.token()?;

                    cursor.skip_whitespace();
                    let value = match cursor.peek() {
                        Some(b'=') => {
                            cursor.at += 1;
                            cursor.skip_whitespace();
                            Some(cursor.value()?)
                        }
                        _ => None,
                    };

                    extension.params.push((name, value));
                }

                list.push(extension);
            }
        }

        Some(list)
    }

    /// The element as a field value carries it, parameters after the name,
    /// each `name` or `name=value`.
    pub fn write(&self, out: &mut String) {
        out.push_str(&self.name);
        for (name, value) in &self.params {
            out.push_str("; ");
            out.push_str(name);
            if let Some(value) = value {
                out.push('=');
                out.push_str(value);
            }
        }
    }

    /// A list of elements as one field value, most preferred first.
    pub fn write_list(list: &[Self]) -> String {
        let mut out = String::new();
        for (index, extension) in list.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            extension.write(&mut out);
        }
        out
    }
}

/// Where [`Extension::parse_list`] has got to in one field value.
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.at).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    /// A token, or `None` when there is none here.
    fn token(&mut self) -> Option<String> {
        let start = self.at;
        while self.peek().is_some_and(|octet| Octets::is_token_bytes(&[octet])) {
            self.at += 1;
        }

        let token = &self.data[start..self.at];
        if token.is_empty() {
            return None;
        }
        // A token is ASCII, so this cannot fail.
        String::from_utf8(token.to_vec()).ok()
    }

    /// A parameter's value: a token, or a quoted-string (RFC 9110 §5.6.4)
    /// that is one once unquoted.
    fn value(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return self.token();
        }

        self.at += 1;
        let mut value = Vec::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.at += 1;
                    break;
                }
                b'\\' => {
                    self.at += 1;
                    value.push(self.peek()?);
                    self.at += 1;
                }
                octet => {
                    value.push(octet);
                    self.at += 1;
                }
            }
        }

        if !Octets::is_token_bytes(&value) {
            return None;
        }
        String::from_utf8(value).ok()
    }
}
