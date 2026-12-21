//! `.netrc` files (`-n`, `--netrc-file`, `--netrc-optional`), as curl reads
//! them (`lib/netrc.c`).
//!
//! Tokens are separated by blanks and newlines; a token in double quotes
//! may hold blanks and the escapes `\"`, `\\`, `\n`, `\r` and `\t`.
//! `machine NAME` starts an entry, `default` an entry for any host, and
//! `login` and `password` fill it. `macdef` skips a macro, up to the first
//! empty line. A line starting with `#` is a comment.

/// One entry: who to log in as on a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetrcEntry {
    /// The host, or `None` for `default`.
    pub machine: Option<String>,
    /// `login`.
    pub login: Option<String>,
    /// `password`.
    pub password: Option<String>,
}

/// A parsed `.netrc`.
#[derive(Clone, Debug, Default)]
pub struct Netrc {
    /// The entries, in order.
    pub entries: Vec<NetrcEntry>,
}

impl Netrc {
    /// The largest file read (curl's `MAX_NETRC_FILE`).
    pub const MAX_SIZE: u64 = 128 * 1024;

    /// Where curl looks by default: `$NETRC`, then `$HOME/.netrc`.
    pub fn default_path() -> Option<std::path::PathBuf> {
        if let Some(path) = std::env::var_os("NETRC").filter(|value| !value.is_empty()) {
            return Some(std::path::PathBuf::from(path));
        }
        std::env::var_os("HOME").filter(|value| !value.is_empty()).map(|home| std::path::Path::new(&home).join(".netrc"))
    }

    /// Reads the file at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or is larger than [`Netrc::MAX_SIZE`].
    pub fn load(path: &std::path::Path) -> std::io::Result<Netrc> {
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > Netrc::MAX_SIZE {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "netrc file too large"));
        }
        let octets = std::fs::read(path)?;
        Ok(Netrc::parse(&String::from_utf8_lossy(&octets)))
    }

    /// Reads netrc text.
    pub fn parse(text: &str) -> Netrc {
        let mut entries: Vec<NetrcEntry> = Vec::new();
        let mut tokens = Netrc::tokens(text).into_iter();
        while let Some(token) = tokens.next() {
            match token.as_str() {
                "machine" => {
                    let Some(name) = tokens.next() else { break };
                    entries.push(NetrcEntry { machine: Some(name), login: None, password: None });
                }
                "default" => entries.push(NetrcEntry { machine: None, login: None, password: None }),
                "login" => {
                    let value = tokens.next();
                    if let Some(entry) = entries.last_mut() {
                        entry.login = value;
                    }
                }
                "password" => {
                    let value = tokens.next();
                    if let Some(entry) = entries.last_mut() {
                        entry.password = value;
                    }
                }
                "account" => {
                    tokens.next();
                }
                _ => {}
            }
        }
        Netrc { entries }
    }

    /// Splits netrc text into tokens, comments and `macdef` bodies left
    /// out.
    fn tokens(text: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut in_macro = false;
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if in_macro {
                if line.trim().is_empty() {
                    in_macro = false;
                }
                continue;
            }
            if line.trim_start().starts_with('#') {
                continue;
            }
            let mut characters = line.chars().peekable();
            loop {
                while characters.next_if(|c| c.is_whitespace()).is_some() {}
                let Some(&first) = characters.peek() else { break };
                let mut token = String::new();
                if first == '"' {
                    characters.next();
                    while let Some(c) = characters.next() {
                        match c {
                            '"' => break,
                            '\\' => match characters.next() {
                                Some('n') => token.push('\n'),
                                Some('r') => token.push('\r'),
                                Some('t') => token.push('\t'),
                                Some(other) => token.push(other),
                                None => break,
                            },
                            other => token.push(other),
                        }
                    }
                } else {
                    while let Some(c) = characters.next_if(|c| !c.is_whitespace()) {
                        token.push(c);
                    }
                }
                if token == "macdef" {
                    in_macro = true;
                    break;
                }
                tokens.push(token);
            }
        }
        tokens
    }

    /// The login and password for `host`: the first `machine` entry for
    /// it (with `login` matching `user` when one is given), else
    /// `default`.
    pub fn lookup(&self, host: &str, user: Option<&str>) -> Option<(String, Option<String>)> {
        let matches = |entry: &&NetrcEntry| user.is_none_or(|user| entry.login.as_deref() == Some(user));
        let entry = self
            .entries
            .iter()
            .filter(|entry| entry.machine.as_deref().is_some_and(|machine| machine.eq_ignore_ascii_case(host)))
            .find(matches)
            .or_else(|| self.entries.iter().filter(|entry| entry.machine.is_none()).find(matches))?;
        Some((entry.login.clone().or_else(|| user.map(str::to_string)).unwrap_or_default(), entry.password.clone()))
    }
}
