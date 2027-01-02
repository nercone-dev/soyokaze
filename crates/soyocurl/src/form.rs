//! `-F`, `--form` and `--form-string`: a `multipart/form-data` body
//! (RFC 7578), read as curl's `formparse` reads its arguments.
//!
//! - `name=content` sends `content`.
//! - `name=@file` uploads a file; `name=<file` sends a file's content as a
//!   plain field; `-` is standard input.
//! - `;type=TYPE`, `;filename=NAME`, `;headers=HEADER` (or
//!   `;headers=@file`) and `;encoder=ENCODING` follow the value.
//! - A value in double quotes may hold `;` and `,`, with `\"` and `\\`.
//!
//! `--form-string` takes the value as it is.

use crate::operation::FormArgument;
use crate::parameters::ParameterError;
use soyokaze::{Body, BodyStream};

/// Where a part's content comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartSource {
    /// The octets given.
    Data(Vec<u8>),
    /// A file, read when the body is sent.
    File(String),
}

/// One part of the form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormPart {
    /// The field name.
    pub name: String,
    /// The content.
    pub source: PartSource,
    /// The file name to announce, if any.
    pub filename: Option<String>,
    /// `Content-Type`, if any.
    pub content_type: Option<String>,
    /// Extra header lines.
    pub headers: Vec<String>,
    /// `Content-Transfer-Encoding`, if any.
    pub encoder: Option<String>,
}

/// A whole form.
#[derive(Clone, Debug, Default)]
pub struct MultipartForm {
    /// The parts, in order.
    pub parts: Vec<FormPart>,
    /// `--form-escape`: names and file names are escaped with backslashes
    /// rather than percent-encoding.
    pub backslash_escape: bool,
}

impl MultipartForm {
    /// Reads every `-F` argument.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadUse`] for an argument without `=`, and
    /// [`ParameterError::ReadError`] for a `<file` or `headers=@file` that
    /// cannot be read.
    pub fn parse(arguments: &[FormArgument], backslash_escape: bool) -> Result<MultipartForm, ParameterError> {
        let mut parts = Vec::with_capacity(arguments.len());
        for argument in arguments {
            parts.push(FormPart::parse(&argument.text, argument.literal)?);
        }
        Ok(MultipartForm { parts, backslash_escape })
    }

    /// A boundary as curl makes one: 24 dashes and 22 random hex digits,
    /// enough that it is in no content by chance.
    pub fn boundary() -> String {
        let mut random = [0u8; 16];
        let _ = soyokaze::helpers::random::Random::fill(&mut random);
        let hex: String = random.iter().map(|byte| format!("{:02x}", byte)).collect();
        format!("------------------------{}", &hex[..22])
    }

    /// Escapes a name or file name for a quoted-string in
    /// `Content-Disposition`.
    fn escape(&self, text: &str) -> String {
        if self.backslash_escape { text.replace('\\', "\\\\").replace('"', "\\\"") } else { text.replace('"', "%22").replace('\r', "%0D").replace('\n', "%0A") }
    }

    /// The head of one part.
    fn head(&self, boundary: &str, part: &FormPart) -> Vec<u8> {
        let mut head = format!("--{}\r\nContent-Disposition: form-data; name=\"{}\"", boundary, self.escape(&part.name));
        if let Some(filename) = &part.filename {
            head.push_str(&format!("; filename=\"{}\"", self.escape(filename)));
        }
        head.push_str("\r\n");
        if let Some(content_type) = &part.content_type {
            head.push_str(&format!("Content-Type: {}\r\n", content_type));
        }
        if let Some(encoder) = &part.encoder {
            head.push_str(&format!("Content-Transfer-Encoding: {}\r\n", encoder));
        }
        for header in &part.headers {
            head.push_str(header);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    /// The body, its length, and the `Content-Type` to send it with.
    ///
    /// # Errors
    ///
    /// A file to upload that cannot be examined.
    pub fn body(&self) -> std::io::Result<(Body, u64, String)> {
        let boundary = MultipartForm::boundary();
        let mut pieces: Vec<PartSource> = Vec::with_capacity(self.parts.len() * 3 + 1);
        let mut length: u64 = 0;
        for part in &self.parts {
            let head = self.head(&boundary, part);
            length += head.len() as u64;
            pieces.push(PartSource::Data(head));
            match &part.source {
                PartSource::Data(data) => {
                    length += data.len() as u64;
                    pieces.push(PartSource::Data(data.clone()));
                }
                PartSource::File(path) => {
                    length += std::fs::metadata(path)?.len();
                    pieces.push(PartSource::File(path.clone()));
                }
            }
            length += 2;
            pieces.push(PartSource::Data(b"\r\n".to_vec()));
        }
        let tail = format!("--{}--\r\n", boundary).into_bytes();
        length += tail.len() as u64;
        pieces.push(PartSource::Data(tail));
        let (sender, stream) = BodyStream::channel(4, Some(length));
        tokio::spawn(async move {
            for piece in pieces {
                match piece {
                    PartSource::Data(data) => {
                        if sender.send(data).await.is_err() {
                            return;
                        }
                    }
                    PartSource::File(path) => {
                        let Ok(mut file) = tokio::fs::File::open(&path).await else {
                            sender.abort(format!("cannot read {}", path));
                            return;
                        };
                        let mut buffer = vec![0u8; 64 * 1024];
                        loop {
                            match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
                                Ok(0) => break,
                                Ok(count) => {
                                    if sender.send(buffer[..count].to_vec()).await.is_err() {
                                        return;
                                    }
                                }
                                Err(error) => {
                                    sender.abort(error.to_string());
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        });
        Ok((Body::Stream(stream), length, format!("multipart/form-data; boundary={}", boundary)))
    }
}

impl FormPart {
    /// Reads one `-F` argument.
    ///
    /// # Errors
    ///
    /// As [`MultipartForm::parse`].
    pub fn parse(text: &str, literal: bool) -> Result<FormPart, ParameterError> {
        let Some((name, value)) = text.split_once('=') else {
            crate::report::Report::warn(&format!("Illegally formatted input field: '{}'", text));
            return Err(ParameterError::BadUse);
        };
        let mut part =
            FormPart { name: name.to_string(), source: PartSource::Data(Vec::new()), filename: None, content_type: None, headers: Vec::new(), encoder: None };
        if literal {
            part.source = PartSource::Data(value.as_bytes().to_vec());
            return Ok(part);
        }
        let (kind, rest) = match value.as_bytes().first() {
            Some(b'@') => (b'@', &value[1..]),
            Some(b'<') => (b'<', &value[1..]),
            _ => (0u8, value),
        };
        let (content, attributes) = FormPart::split(rest);
        for attribute in attributes {
            let (key, value) = attribute.split_once('=').unwrap_or((attribute.as_str(), ""));
            let value = FormPart::unquote(value.trim());
            match key.trim().to_ascii_lowercase().as_str() {
                "type" => part.content_type = Some(value),
                "filename" => part.filename = Some(value),
                "encoder" => part.encoder = Some(value),
                "headers" => {
                    if let Some(path) = value.strip_prefix('@') {
                        let octets = crate::operation::Operation::read_source(path)?;
                        for line in String::from_utf8_lossy(&octets).lines() {
                            let trimmed = line.trim_start();
                            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                                part.headers.push(line.to_string());
                            }
                        }
                    } else {
                        part.headers.push(value);
                    }
                }
                _ => crate::report::Report::warn(&format!("skip unknown form field: {}", attribute)),
            }
        }
        match kind {
            b'@' => {
                if part.filename.is_none() {
                    let base = content.rsplit('/').next().unwrap_or(&content).to_string();
                    part.filename = Some(if content == "-" { String::new() } else { base });
                }
                if part.content_type.is_none() {
                    part.content_type = Some(FormPart::guess_type(&content).to_string());
                }
                // Standard input is read now: the body may be sent again, for
                // a redirect or a challenge. So is whatever else can be read
                // only once and has no length to announce, such as a FIFO or
                // the shell's <(command).
                let once = content == "-" || std::fs::metadata(&content).is_ok_and(|metadata| !metadata.is_file());
                part.source = if once { PartSource::Data(crate::operation::Operation::read_source(&content)?) } else { PartSource::File(content) };
            }
            b'<' => part.source = PartSource::Data(crate::operation::Operation::read_source(&content)?),
            _ => part.source = PartSource::Data(content.into_bytes()),
        }
        Ok(part)
    }

    /// Splits a value from its `;attribute` list, minding double quotes.
    fn split(text: &str) -> (String, Vec<String>) {
        let mut pieces: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut quoted = false;
        let mut characters = text.chars().peekable();
        while let Some(c) = characters.next() {
            match c {
                '"' => {
                    quoted = !quoted;
                    current.push(c);
                }
                '\\' if quoted => {
                    current.push(c);
                    if let Some(next) = characters.next() {
                        current.push(next);
                    }
                }
                ';' if !quoted => pieces.push(std::mem::take(&mut current)),
                other => current.push(other),
            }
        }
        pieces.push(current);
        let value = FormPart::unquote(pieces.first().map_or("", String::as_str));
        (value, pieces.into_iter().skip(1).filter(|piece| !piece.trim().is_empty()).collect())
    }

    /// Takes the double quotes and backslash escapes off a value.
    fn unquote(text: &str) -> String {
        let Some(inner) = text.strip_prefix('"') else { return text.to_string() };
        let mut out = String::with_capacity(inner.len());
        let mut characters = inner.chars();
        while let Some(c) = characters.next() {
            match c {
                '"' => break,
                '\\' => {
                    if let Some(next) = characters.next() {
                        out.push(next);
                    }
                }
                other => out.push(other),
            }
        }
        out
    }

    /// The `Content-Type` curl gives a file by its extension.
    pub fn guess_type(path: &str) -> &'static str {
        let extension = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        match extension.as_str() {
            "gif" => "image/gif",
            "jpg" | "jpeg" => "image/jpeg",
            "png" => "image/png",
            "svg" => "image/svg+xml",
            "txt" => "text/plain",
            "htm" | "html" => "text/html",
            "json" => "application/json",
            "pdf" => "application/pdf",
            "xml" => "application/xml",
            _ => "application/octet-stream",
        }
    }
}
