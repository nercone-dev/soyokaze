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

/// How the file system the root lies on compares names.
///
/// Routes compare paths octet for octet. A file system that takes `/ADMIN`
/// for `/admin` (macOS by default, a case-folding directory on Linux), or
/// two Unicode spellings of `é` for one name (macOS always), would serve a
/// file by a path that slipped past the route written for it. So where names
/// are not compared exactly, a path must name each entry the way it is
/// stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameComparison {
    /// Whether names differing only in case name one file.
    pub case: bool,
    /// Whether names differing only in Unicode normalization may.
    pub forms: bool,
    /// Whether resolving a path gives each name as it is stored, which
    /// spares reading a directory to find out.
    pub canonical: bool,
}

impl NameComparison {
    /// Finds out how names are compared under `root`, by looking an entry of
    /// it (or the root itself, when none has a letter) up with its case
    /// swapped.
    pub fn probe(root: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;

        let forms = cfg!(target_os = "macos");
        let entries = std::fs::read_dir(root).into_iter().flatten().flatten().map(|entry| entry.path());
        let found = entries.chain(std::iter::once(root.to_owned())).find_map(|path| {
            let name = path.file_name()?.to_str()?;
            let swapped: String = name
                .chars()
                .map(|character| if character.is_ascii_lowercase() { character.to_ascii_uppercase() } else { character.to_ascii_lowercase() })
                .collect();
            let link = std::fs::symlink_metadata(&path).ok()?.is_symlink();
            (swapped != name && !link).then(|| (path.with_file_name(swapped), path))
        });
        let Some((swapped, path)) = found else {
            return Self { case: forms, forms, canonical: false };
        };

        let identity = |path: &Path| std::fs::symlink_metadata(path).ok().map(|metadata| (metadata.dev(), metadata.ino()));
        let case = identity(&swapped).is_some_and(|other| Some(other) == identity(&path));
        let canonical = case && std::fs::canonicalize(&swapped).is_ok_and(|resolved| resolved == path);
        Self { case, forms, canonical }
    }

    /// Whether `name` could name an entry stored under another name.
    pub fn folds(&self, name: &str) -> bool {
        self.case || (self.forms && !name.is_ascii())
    }

    /// Whether every segment of `path` below `root` is the stored name of
    /// the entry it reaches. Reads the file system, so it blocks.
    pub fn exact(&self, root: &Path, path: &Path) -> bool {
        let Ok(below) = path.strip_prefix(root) else {
            return false;
        };
        let mut directory = root.to_owned();
        for segment in below.iter() {
            let entry = directory.join(segment);
            if segment.to_str().is_none_or(|name| self.folds(name)) {
                // A link resolves to its target's name, so its own is only
                // found in the directory.
                let plain = self.canonical && std::fs::symlink_metadata(&entry).is_ok_and(|metadata| !metadata.is_symlink());
                let stored = match plain {
                    true => std::fs::canonicalize(&entry).is_ok_and(|resolved| resolved.file_name() == Some(segment)),
                    false => std::fs::read_dir(&directory).is_ok_and(|mut entries| entries.any(|entry| entry.is_ok_and(|entry| entry.file_name() == segment))),
                };
                if !stored {
                    return false;
                }
            }
            directory = entry;
        }
        true
    }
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
    /// How names are compared under it.
    pub names: NameComparison,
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
            names: NameComparison::probe(&root),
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
                Lookup::Directory(directory) => self.directory(path, &directory, values).await.unwrap_or_else(|| Response::new(404)),
                Lookup::Missing => Response::new(404),
            };
        }

        // In `try_files`, `$path` and `$rest` are the path as it is looked
        // up: decoded, normalized, and with the prefix taken off when the
        // route strips it.
        let lookup = Values { path, query: None, rest: path, ..values.clone() };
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
                // Only the request's own path can be answered by sending the
                // client to it slashed. A fallback that is a directory would
                // send it from one path of its own to the next for ever.
                Lookup::Directory(directory) => {
                    if (candidate.ends_with('/') || candidate == path)
                        && let Some(response) = self.directory(&candidate, &directory, values).await
                    {
                        return response;
                    }
                }
                Lookup::Missing => {}
            }
        }
        Response::new(404)
    }

    /// What `path` names under the root, refusing dotfiles (unless allowed),
    /// anything that resolves outside the root (unless allowed), and a path
    /// that reaches an entry by another name than its own
    /// ([`NameComparison`]).
    ///
    /// A path ending in `/` names a directory: the index file it holds, when
    /// it holds one, or else the directory itself, but never a file of that
    /// name. A file would otherwise answer to `/file/` too, which a route for
    /// `/file` does not cover.
    pub async fn lookup(&self, path: &str) -> Lookup {
        let mut joined = self.root.clone();
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            if segment == "." || segment == ".." || (segment.starts_with('.') && !self.dotfiles) {
                return Lookup::Missing;
            }
            joined.push(segment);
        }

        let slashed = path.ends_with('/');
        let index = if slashed { self.index.clone() } else { Vec::new() };
        let (root, names, outside) = (self.root.clone(), self.names, self.follow_symlinks_outside);
        // One trip to the blocking pool for the whole lookup, rather than one
        // for each call to the file system.
        let looking = tokio::task::spawn_blocking(move || {
            let Some((resolved, metadata)) = Self::resolve(&root, &joined, outside) else {
                return Lookup::Missing;
            };
            if joined.components().skip(root.components().count()).any(|segment| segment.as_os_str().to_str().is_none_or(|name| names.folds(name)))
                && !(names.canonical && resolved == joined)
                && !names.exact(&root, &joined)
            {
                return Lookup::Missing;
            }
            if metadata.is_file() && !slashed {
                return Lookup::File(resolved);
            }
            if !metadata.is_dir() {
                return Lookup::Missing;
            }
            let index = index.iter().find_map(|name| Self::resolve(&root, &resolved.join(name), outside).filter(|(_, metadata)| metadata.is_file()));
            match index {
                Some((file, _)) => Lookup::File(file),
                None => Lookup::Directory(resolved),
            }
        });
        looking.await.unwrap_or(Lookup::Missing)
    }

    /// `path` with its links followed, and what it is, unless it leads
    /// outside `root` and may not. Blocks.
    pub fn resolve(root: &Path, path: &Path, outside: bool) -> Option<(PathBuf, std::fs::Metadata)> {
        let resolved = std::fs::canonicalize(path).ok()?;
        if !outside && !resolved.starts_with(root) {
            return None;
        }
        let metadata = std::fs::metadata(&resolved).ok()?;
        Some((resolved, metadata))
    }

    /// A directory without an index: redirected to its slashed path, listed,
    /// or `None` when there is nothing to serve for it.
    pub async fn directory(&self, path: &str, directory: &Path, values: &Values<'_>) -> Option<Response> {
        if !path.ends_with('/') {
            // RFC 9110 §15.4.2: relative references in the index resolve
            // against the slashed path, so the client is sent there.
            // Built from the normalized path, encoded once: the raw path
            // would be encoded twice (`%20` as `%2520`), and a raw `//docs`
            // would make a protocol-relative reference to a host `docs`.
            let query = values.query.map(|query| format!("?{query}")).unwrap_or_default();
            let normalized = RequestPath::parse(values.path).map(|path| path.normalized).unwrap_or_else(|_| "/".to_owned());
            let location = format!("{}/{query}", RequestPath::encode(&normalized));
            return Some(Response::new(301).with_header("location", location));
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
            let mut wanted: Vec<(Compression, f32)> =
                self.precompressed.iter().map(|coding| (*coding, accept.quality(coding.as_str()))).filter(|(_, quality)| *quality > 0.0).collect();
            // Stable, so the configured order settles ties.
            wanted.sort_by(|(_, a), (_, b)| b.total_cmp(a));
            if !wanted.is_empty() {
                let (root, original, outside) = (self.root.clone(), path.to_owned(), self.follow_symlinks_outside);
                let looking = tokio::task::spawn_blocking(move || {
                    wanted.into_iter().find_map(|(coding, _)| {
                        let sibling = format!("{original}{}", Self::extension(coding));
                        let (resolved, metadata) = Self::resolve(&root, Path::new(&sibling), outside)?;
                        Some((coding, resolved.to_str().filter(|_| metadata.is_file())?.to_owned()))
                    })
                });
                chosen = looking.await.unwrap_or(None);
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
        let mut page =
            format!("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of {title}</title></head><body>\n<h1>Index of {title}</h1>\n<ul>\n");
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
