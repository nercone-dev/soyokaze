//! Path patterns and the order routes are tried in.
//!
//! A route matches a path one of three ways ([`PathPattern`]), and the ways
//! rank, whatever order the routes are written in:
//!
//! 1. an exact path;
//! 2. a glob, in the order the routes are written;
//! 3. the longest prefix.
//!
//! A glob ranks above every prefix because a configuration nearly always
//! has a catch-all prefix (`/`), which would otherwise leave every glob
//! unreachable, and because a glob is written to pick out a few paths
//! (`/assets/*.css`) where a prefix covers a subtree. See `.docs/soyox.md`.

/// A glob: `*` matches any run of characters but `/`, `**` any run at all,
/// `?` one character but `/`, and everything else itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    tokens: Vec<GlobToken>,
}

/// One piece of a [`Glob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobToken {
    /// Itself.
    Literal(String),
    /// `?`.
    One,
    /// `*`.
    Segment,
    /// `**`.
    Any,
}

impl Glob {
    /// The most wildcards a glob may have. Matching is linear in the path
    /// for each wildcard, so a bound keeps a pattern from making matching
    /// expensive.
    pub const MAX_WILDCARDS: usize = 16;

    /// Reads a glob.
    ///
    /// # Errors
    ///
    /// Returns a message when it does not begin with `/`, has more than
    /// [`Glob::MAX_WILDCARDS`] wildcards, or `***`.
    pub fn parse(pattern: &str) -> Result<Self, String> {
        if !pattern.starts_with('/') {
            return Err(format!("{pattern:?} does not begin with /"));
        }
        if pattern.contains("***") {
            return Err(format!("{pattern:?}: `***` means nothing; use `**`"));
        }

        let mut tokens = Vec::new();
        let mut literal = String::new();
        let mut characters = pattern.chars().peekable();
        while let Some(character) = characters.next() {
            let token = match character {
                '?' => GlobToken::One,
                '*' if characters.peek() == Some(&'*') => {
                    characters.next();
                    GlobToken::Any
                }
                '*' => GlobToken::Segment,
                character => {
                    literal.push(character);
                    continue;
                }
            };
            if !literal.is_empty() {
                tokens.push(GlobToken::Literal(std::mem::take(&mut literal)));
            }
            tokens.push(token);
        }
        if !literal.is_empty() {
            tokens.push(GlobToken::Literal(literal));
        }

        let wildcards = tokens.iter().filter(|token| !matches!(token, GlobToken::Literal(_))).count();
        if wildcards > Self::MAX_WILDCARDS {
            return Err(format!("{pattern:?} has more than {} wildcards", Self::MAX_WILDCARDS));
        }
        Ok(Self { tokens })
    }

    /// Whether `path` fits this glob, whole.
    pub fn matches(&self, path: &str) -> bool {
        Self::match_from(&self.tokens, path)
    }

    /// Whether `path` fits `tokens`.
    ///
    /// Computed as the set of positions in `path` each token can end at,
    /// token by token, so the work is linear in the path for each token
    /// whatever the pattern: a backtracking matcher would be exponential in
    /// the wildcards on a path built to defeat it, and paths come from
    /// clients.
    pub fn match_from(tokens: &[GlobToken], path: &str) -> bool {
        let length = path.len();
        let mut reachable = vec![false; length + 1];
        reachable[0] = true;

        for token in tokens {
            let mut next = vec![false; length + 1];
            match token {
                GlobToken::Literal(literal) => {
                    for start in (0..=length).filter(|&start| reachable[start]) {
                        if path[start..].starts_with(literal.as_str()) {
                            next[start + literal.len()] = true;
                        }
                    }
                }
                GlobToken::One => {
                    for start in (0..=length).filter(|&start| reachable[start]) {
                        if let Some(character) = path[start..].chars().next().filter(|&character| character != '/') {
                            next[start + character.len_utf8()] = true;
                        }
                    }
                }
                GlobToken::Segment | GlobToken::Any => {
                    let crosses = matches!(token, GlobToken::Any);
                    let mut open = false;
                    for (position, character) in path.char_indices().map(|(index, character)| (index, Some(character))).chain(std::iter::once((length, None))) {
                        open |= reachable[position];
                        if open {
                            next[position] = true;
                        }
                        if character == Some('/') && !crosses {
                            open = false;
                        }
                    }
                }
            }
            reachable = next;
        }

        reachable[length]
    }
}

/// How a route matches a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPattern {
    /// The path, exactly.
    Exact(String),
    /// Paths that begin with this.
    Prefix(String),
    /// Paths that fit this.
    Glob(Glob),
}

impl PathPattern {
    /// The rank of this kind of pattern: lower is tried first.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Exact(_) => 0,
            Self::Glob(_) => 1,
            Self::Prefix(_) => 2,
        }
    }

    /// Whether `path` matches.
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => path.starts_with(prefix.as_str()),
            Self::Glob(glob) => glob.matches(path),
        }
    }

    /// What is left of `path` after this pattern's prefix, for a route that
    /// strips it; always begins with `/`. Only a prefix strips anything, and
    /// only whole segments: with `/static`, `/static/a` leaves `/a`, but
    /// `/staticfoo` and `/static../a` stay as they are, or they would become
    /// `/foo` and `/../a`, paths the client never asked for.
    pub fn rest<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        let Self::Prefix(prefix) = self else {
            return std::borrow::Cow::Borrowed(path);
        };
        std::borrow::Cow::Borrowed(match path.strip_prefix(prefix.trim_end_matches('/')) {
            Some("") => "/",
            Some(rest) if rest.starts_with('/') => rest,
            _ => path,
        })
    }

    /// The order in which `patterns` are tried, as indices: exact first,
    /// then globs in the order given, then prefixes longest first (and in
    /// the order given at equal length).
    pub fn order(patterns: &[&PathPattern]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..patterns.len()).collect();
        order.sort_by_key(|&index| {
            let pattern = patterns[index];
            let length = match pattern {
                Self::Prefix(prefix) => prefix.len(),
                _ => 0,
            };
            (pattern.rank(), std::cmp::Reverse(length), index)
        });
        order
    }
}
