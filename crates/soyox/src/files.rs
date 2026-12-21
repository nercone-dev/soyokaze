//! Serving files from a directory.
//!
//! The path a request names is never handed to the file system as it came.
//! It is the path [`crate::path::RequestPath`] decoded and normalized (no
//! `..`, no NUL, valid UTF-8), joined under the root a segment at a time;
//! a segment beginning with `.` is refused unless dotfiles are allowed; and
//! the joined path is resolved (`canonicalize`) and checked to still lie
//! under the root, so a symbolic link inside the tree cannot lead out of it
//! unless that is explicitly allowed. What is then opened is the resolved
//! path. A link swapped in between the check and the open could still lead
//! out; only someone who can already write inside the root can do that.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use soyokaze::{Compression, FileResponse, Method, Request, Response};

use crate::compression::{AcceptEncoding, Vary};
use crate::config::StaticSection;
use crate::path::RequestPath;
use crate::template::{Template, Values};

/// One entry of `try_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TryEntry {
    /// A path to try, written as a template.
    Path(Template),
    /// The status to answer when nothing before it was found (`=404`).
    Status(u16),
}

/// What a path under the root turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// A regular file, at this resolved path.
    File(PathBuf),
    /// A directory, at this resolved path.
    Directory(PathBuf),
    /// Nothing that may be served.
    Missing,
}

/// A route that serves files.
#[derive(Debug, Clone)]
pub struct StaticFiles {
    /// The root, resolved.
    pub root: PathBuf,
    /// Whether the route's prefix is taken off before the lookup.
    pub strip_prefix: bool,
    /// Index file names.
    pub index: Vec<String>,
    /// Whether directories without an index are listed.
    pub listing: bool,
    /// Fallbacks.
    pub try_files: Vec<TryEntry>,
    /// Precompressed siblings looked for, in preference order.
    pub precompressed: Vec<Compression>,
    /// Whether dot-segments are served.
    pub dotfiles: bool,
    /// Whether links may lead outside the root.
    pub follow_symlinks_outside: bool,
    /// The most ranges answered at once.
    pub max_ranges: usize,
    /// `Cache-Control` added to files served.
    pub cache_control: Option<String>,
}

impl StaticFiles {
    /// The most entries a directory listing shows; a directory with more is
    /// listed this far, so a huge directory cannot make a huge page.
    pub const MAX_LISTING: usize = 10_000;

    /// The route a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message when the root is not a directory, a `try_files`
    /// entry does not parse, or a precompressed coding is unknown.
    pub fn from_section(section: &StaticSection) -> Result<Self, String> {
        let root = std::fs::canonicalize(&section.root).map_err(|error| format!("root {:?}: {error}", section.root))?;
        if !root.is_dir() {
            return Err(format!("root {:?} is not a directory", section.root));
        }

        for name in &section.index {
            if name.is_empty() || name.contains('/') || name.starts_with('.') && !section.dotfiles {
                return Err(format!("index {name:?} must be a plain file name"));
            }
        }

        let mut try_files = Vec::with_capacity(section.try_files.len());
        for (position, entry) in section.try_files.iter().enumerate() {
            match entry.strip_prefix('=') {
                Some(status) => {
                    let status: u16 = status.parse().map_err(|_| format!("try_files {entry:?}: `=` must be followed by a status"))?;
                    if !(200..600).contains(&status) || position + 1 != section.try_files.len() {
                        return Err(format!("try_files {entry:?}: a status (200 to 599) may only be the last entry"));
                    }
                    try_files.push(TryEntry::Status(status));
                }
                None => try_files.push(TryEntry::Path(Template::parse(entry)?)),
            }
        }

        let precompressed = section
            .precompressed
            .iter()
            .map(|name| match Compression::parse(name) {
                Some(coding @ (Compression::Brotli | Compression::Zstd | Compression::Gzip)) => Ok(coding),
                _ => Err(format!("precompressed {name:?}: only br, zstd and gzip have a sibling file extension")),
            })
            .collect::<Result<Vec<_>, _>>()?;

        if section.cache_control.as_ref().is_some_and(|value| value.bytes().any(|octet| octet < 0x20 || octet == 0x7f)) {
            return Err("cache_control holds a control character".into());
        }

        Ok(Self {
            root,
            strip_prefix: section.strip_prefix,
            index: section.index.clone(),
            listing: section.listing,
            try_files,
            precompressed,
            dotfiles: section.dotfiles,
            follow_symlinks_outside: section.follow_symlinks_outside,
            max_ranges: section.max_ranges,
            cache_control: section.cache_control.clone(),
        })
    }

    /// The extension a precompressed sibling in `coding` carries.
    pub fn extension(coding: Compression) -> &'static str {
        match coding {
            Compression::Brotli => ".br",
            Compression::Zstd => ".zst",
            Compression::Gzip => ".gz",
            Compression::Deflate | Compression::Auto => "",
        }
    }

    /// Answers `request` for the (normalized) `path`; `values` describe the
    /// request as it was received.
    pub async fn serve(&self, request: &Request, path: &str, values: &Values<'_>) -> Response {
        if !matches!(request.method, Method::GET | Method::HEAD) {
            return Response::new(405).with_header("allow", "GET, HEAD");
        }

        if self.try_files.is_empty() {
            return match self.lookup(path).await {
                Lookup::File(file) => self.file(request, &file).await,
                Lookup::Directory(directory) => self.directory(request, path, &directory, values).await.unwrap_or_else(|| Response::new(404)),
                Lookup::Missing => Response::new(404),
            };
        }

        // In `try_files`, `$path` and `$rest` are the path as it is looked
        // up: decoded, normalized, and with the prefix taken off when the
        // route strips it.
        let lookup = Values { request_uri: path, rest: path, ..values.clone() };
        for entry in &self.try_files {
            let candidate = match entry {
                TryEntry::Status(status) => return Response::new(*status),
                TryEntry::Path(template) => template.render(&lookup),
            };
            let Ok(candidate) = RequestPath::remove_dot_segments(&candidate) else {
                continue;
            };
            match self.lookup(&candidate).await {
                Lookup::File(file) => return self.file(request, &file).await,
                Lookup::Directory(directory) => {
                    if let Some(response) = self.directory(request, &candidate, &directory, values).await {
                        return response;
                    }
                }
                Lookup::Missing => {}
            }
        }
        Response::new(404)
    }

    /// What `path` names under the root, refusing dotfiles (unless allowed)
    /// and anything that resolves outside the root (unless allowed).
    pub async fn lookup(&self, path: &str) -> Lookup {
        let mut joined = self.root.clone();
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            if segment == "." || segment == ".." || (segment.starts_with('.') && !self.dotfiles) {
                return Lookup::Missing;
            }
            joined.push(segment);
        }

        let Ok(resolved) = tokio::fs::canonicalize(&joined).await else {
            return Lookup::Missing;
        };
        if !self.follow_symlinks_outside && !resolved.starts_with(&self.root) {
            return Lookup::Missing;
        }
        match tokio::fs::metadata(&resolved).await {
            Ok(metadata) if metadata.is_file() => Lookup::File(resolved),
            Ok(metadata) if metadata.is_dir() => Lookup::Directory(resolved),
            _ => Lookup::Missing,
        }
    }

    /// A directory: redirected to its slashed path, served by its index,
    /// listed, or `None` when there is nothing to serve for it.
    pub async fn directory(&self, request: &Request, path: &str, directory: &Path, values: &Values<'_>) -> Option<Response> {
        if !path.ends_with('/') {
            // RFC 9110 §15.4.2: relative references in the index resolve
            // against the slashed path, so the client is sent there.
            // Built from the normalized path, encoded once: the raw path
            // would be encoded twice (`%20` as `%2520`), and a raw `//docs`
            // would make a protocol-relative reference to a host `docs`.
            let query = values.query().map(|query| format!("?{query}")).unwrap_or_default();
            let normalized = RequestPath::parse(values.path()).map(|path| path.normalized).unwrap_or_else(|_| "/".to_owned());
            let location = format!("{}/{query}", RequestPath::encode(&normalized));
            return Some(Response::new(301).with_header("location", location));
        }

        for name in &self.index {
            let candidate = directory.join(name);
            if let Ok(resolved) = tokio::fs::canonicalize(&candidate).await
                && (self.follow_symlinks_outside || resolved.starts_with(&self.root))
                && tokio::fs::metadata(&resolved).await.is_ok_and(|metadata| metadata.is_file())
            {
                return Some(self.file(request, &resolved).await);
            }
        }

        if self.listing {
            return Some(self.list(path, directory).await);
        }
        None
    }

    /// Serves the regular file at `file`, or its precompressed sibling when
    /// the client accepts one.
    pub async fn file(&self, request: &Request, file: &Path) -> Response {
        let Some(path) = file.to_str() else {
            return Response::new(404);
        };
        let media = FileResponse::content_type(path);

        let mut chosen = None;
        if !self.precompressed.is_empty() {
            let accept = AcceptEncoding::of(&request.headers);
            let mut best = 0.0;
            for coding in &self.precompressed {
                let quality = accept.quality(coding.as_str());
                if quality <= best {
                    continue;
                }
                let sibling = format!("{path}{}", Self::extension(*coding));
                if let Ok(resolved) = tokio::fs::canonicalize(&sibling).await
                    && (self.follow_symlinks_outside || resolved.starts_with(&self.root))
                    && tokio::fs::metadata(&resolved).await.is_ok_and(|metadata| metadata.is_file())
                    && let Some(resolved) = resolved.to_str()
                {
                    best = quality;
                    chosen = Some((*coding, resolved.to_owned()));
                }
            }
        }

        let mut response = match &chosen {
            Some((coding, sibling)) => {
                let mut response = FileResponse::serve_ranges(request, sibling.as_str(), self.max_ranges).await;
                if response.headers.contains("content-type") && !response.headers.get("content-type").is_some_and(|value| value.starts_with("multipart/")) {
                    response.headers.set("content-type", media);
                }
                if matches!(response.status_code, 200 | 206) {
                    response.headers.set("content-encoding", coding.as_str());
                }
                response
            }
            None => FileResponse::serve_ranges(request, path, self.max_ranges).await,
        };

        if !self.precompressed.is_empty() {
            Vary::add(&mut response.headers, "accept-encoding");
        }
        if let Some(value) = &self.cache_control
            && matches!(response.status_code, 200 | 206 | 304)
        {
            response.headers.set("cache-control", value.as_str());
        }
        response
    }

    /// An HTML listing of `directory`, whose request path is `path`.
    ///
    /// Every name is HTML-escaped and percent-encoded in its link, so a file
    /// named to look like markup is shown as its name.
    pub async fn list(&self, path: &str, directory: &Path) -> Response {
        let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
            return Response::new(403);
        };

        let mut names = Vec::new();
        while names.len() < Self::MAX_LISTING {
            let Ok(Some(entry)) = entries.next_entry().await else {
                break;
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') && !self.dotfiles {
                continue;
            }
            let is_directory = entry.file_type().await.is_ok_and(|kind| kind.is_dir());
            names.push((name, is_directory));
        }
        names.sort();

        let title = Html::escape(path);
        let mut page = format!("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of {title}</title></head><body>\n<h1>Index of {title}</h1>\n<ul>\n");
        if path != "/" {
            page.push_str("<li><a href=\"../\">../</a></li>\n");
        }
        for (name, is_directory) in &names {
            let slash = if *is_directory { "/" } else { "" };
            let link = soyokaze::codecs::percent::Percent::encode(name.as_bytes(), |octet| octet.is_ascii_alphanumeric() || b"-._~".contains(&octet));
            let _ = writeln!(page, "<li><a href=\"{link}{slash}\">{}{slash}</a></li>", Html::escape(name));
        }
        page.push_str("</ul>\n</body></html>\n");
        soyokaze::HTMLResponse::new(page)
    }
}

/// HTML text escaping.
pub struct Html;

impl Html {
    /// `text` with `&`, `<`, `>`, `"` and `'` written as character
    /// references, safe in element content and quoted attributes.
    pub fn escape(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for character in text.chars() {
            match character {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                character => out.push(character),
            }
        }
        out
    }
}
