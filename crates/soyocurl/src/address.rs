//! Reading the URLs given on the command line the way curl does: guessing a
//! missing scheme, taking credentials out of the authority, dropping the
//! fragment, adding `--url-query` and `-G` data to the query, encoding
//! international host names (IDNA, RFC 5891, as A-labels with RFC 3492), and
//! removing dot segments (RFC 3986 §5.2.4) unless `--path-as-is`.

use crate::failure::Failure;

/// A URL as the command line gave it, taken apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The scheme, lower case.
    pub scheme: String,
    /// The user from the URL, percent-decoded.
    pub user: Option<String>,
    /// The password from the URL, percent-decoded.
    pub password: Option<String>,
    /// The host, IPv6 without brackets, IDN as A-labels.
    pub host: String,
    /// The port given, if any.
    pub port: Option<u16>,
    /// Path and query, at least `/`.
    pub target: String,
}

impl Address {
    /// The scheme curl guesses for a URL without one, from the host's
    /// first label (`ftp.`, `dict.`, `ldap.`, `imap.`, `smtp.`, `pop3.`),
    /// else `default` (`--proto-default`) or `http`.
    pub fn guess_scheme(host: &str, default: Option<&str>) -> String {
        if let Some(default) = default {
            return default.to_ascii_lowercase();
        }
        let lower = host.to_ascii_lowercase();
        for prefix in ["ftp", "dict", "ldap", "imap", "smtp", "pop3"] {
            if lower.starts_with(&format!("{}.", prefix)) {
                return prefix.to_string();
            }
        }
        "http".to_string()
    }

    /// Reads a command line URL.
    ///
    /// # Errors
    ///
    /// [`Failure::URL_MALFORMAT`] for what cannot be a URL.
    pub fn parse(text: &str, default_scheme: Option<&str>, path_as_is: bool) -> Result<Address, Failure> {
        let malformed = |why: &str| Failure::new(Failure::URL_MALFORMAT, format!("URL rejected: {}", why));
        let text = text.trim();
        if text.is_empty() {
            return Err(Failure::new(Failure::URL_MALFORMAT, "No URL specified"));
        }
        if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(malformed("Malformed input to a URL function"));
        }
        // As curl, one to three slashes will do after the scheme, and a name
        // and colon with none after them are a host and its port.
        let (scheme, rest) = match Address::scheme_of(text) {
            Some((scheme, after)) if after.starts_with('/') => {
                let slashes = after.bytes().take_while(|b| *b == b'/').count();
                let rest = match scheme.as_str() {
                    "file" if slashes == 1 => after,
                    "file" => &after[2..],
                    _ if slashes > 3 => return Err(malformed("Unsupported number of slashes following scheme")),
                    _ => &after[slashes..],
                };
                (Some(scheme), rest)
            }
            _ => (None, text),
        };
        if scheme.as_deref() == Some("file") {
            let path = rest.split(['?', '#']).next().unwrap_or("");
            let path = path.strip_prefix("localhost").unwrap_or(path);
            return Ok(Address { scheme: "file".into(), user: None, password: None, host: String::new(), port: None, target: path.to_string() });
        }
        let rest = rest.split('#').next().unwrap_or(rest);
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, authority),
        };
        let decode = |text: &str| String::from_utf8_lossy(&soyokaze::codecs::percent::Percent::decode(text.as_bytes())).into_owned();
        let (user, password) = match userinfo {
            Some(userinfo) => match userinfo.split_once(':') {
                Some((user, password)) => (Some(decode(user)), Some(decode(password))),
                None => (Some(decode(userinfo)), None),
            },
            None => (None, None),
        };
        let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(|| malformed("Bad IPv6 address"))?;
            let host = host.split("%25").next().unwrap_or(host);
            host.parse::<std::net::Ipv6Addr>().map_err(|_| malformed("Bad IPv6 address"))?;
            (host.to_ascii_lowercase(), after.strip_prefix(':'))
        } else {
            match hostport.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), Some(port)),
                None => (hostport.to_string(), None),
            }
        };
        let port = match port {
            Some("") | None => None,
            Some(digits) => Some(
                digits.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| malformed("Port number was not a decimal number between 0 and 65535"))?,
            ),
        };
        if host.is_empty() {
            return Err(malformed("No host part in the URL"));
        }
        if host.contains(':') && !hostport.starts_with('[') {
            return Err(malformed("Port number was not a decimal number between 0 and 65535"));
        }
        let host = Address::idna(&host).ok_or_else(|| malformed("Bad hostname"))?;
        let scheme = scheme.unwrap_or_else(|| Address::guess_scheme(&host, default_scheme));
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (tail, None),
        };
        let mut path = if path.is_empty() { "/".to_string() } else { path.to_string() };
        if !path_as_is {
            path = soyokaze::URL::remove_dot_segments(&path);
        }
        let path = Address::encode_unsafe(&path);
        let target = match query {
            Some(query) => format!("{}?{}", path, Address::encode_unsafe(query)),
            None => path,
        };
        Ok(Address { scheme, user, password, host, port, target })
    }

    /// The scheme `text` begins with (RFC 3986 §3.1), lower case, and what
    /// follows its colon.
    pub fn scheme_of(text: &str) -> Option<(String, &str)> {
        let (scheme, after) = text.split_once(':')?;
        let valid =
            scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        valid.then(|| (scheme.to_ascii_lowercase(), after))
    }

    /// Percent-encodes the octets curl encodes in a path or query: spaces
    /// and those outside ASCII.
    pub fn encode_unsafe(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for b in text.bytes() {
            if b == b' ' || b >= 0x80 {
                out.push_str(&format!("%{:02X}", b));
            } else {
                out.push(b as char);
            }
        }
        out
    }

    /// Where a `Location` field leads from this URL, percent-encoded as curl
    /// encodes it: servers write spaces and octets outside ASCII into it as
    /// they are. A space in the query becomes `+`, one before it `%20`. The
    /// credentials of this URL stay with a path, and go from a URL that
    /// names a host.
    ///
    /// # Errors
    ///
    /// [`Failure::URL_MALFORMAT`] for what cannot be a URL, and
    /// [`Failure::UNSUPPORTED_PROTOCOL`] for one that names no host, such as
    /// `mailto:`.
    pub fn redirected(&self, location: &[u8], path_as_is: bool) -> Result<Address, Failure> {
        let malformed = |why: String| Failure::new(Failure::URL_MALFORMAT, format!("The redirect target URL could not be parsed: {}", why));
        let mut reference = String::with_capacity(location.len());
        for &b in location.trim_ascii() {
            match b {
                b' ' if reference.contains('?') => reference.push('+'),
                b' ' | 0x80.. => reference.push_str(&format!("%{:02X}", b)),
                _ => reference.push(b as char),
            }
        }
        // An absolute URL is read as it is, credentials included; the
        // library's resolver gives those up, and knows only the schemes it
        // can dial, where another is to be refused as a protocol.
        if let Some((scheme, after)) = Address::scheme_of(&reference) {
            let web = matches!(scheme.as_str(), "http" | "https");
            if !after.starts_with('/') {
                return Err(match web {
                    true => malformed("no host follows the scheme".into()),
                    false => Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Protocol \"{}\" not supported", scheme)),
                });
            }
            let address = Address::parse(&reference, None, path_as_is)?;
            if web {
                soyokaze::URL::parse(&address.url()).map_err(|error| malformed(error.to_string()))?;
            }
            return Ok(address);
        }
        let base = soyokaze::URL::parse(&self.url()).map_err(|error| malformed(error.to_string()))?;
        let url = base.resolve(&reference).map_err(|error| malformed(error.to_string()))?;
        let host = if url.host.contains(':') { format!("[{}]", url.host) } else { url.host };
        let mut address = Address::parse(&format!("{}://{}:{}{}", url.scheme, host, url.port, url.target), None, path_as_is)?;
        if !reference.starts_with("//") {
            (address.user, address.password) = (self.user.clone(), self.password.clone());
        }
        Ok(address)
    }

    /// A host name with every non-ASCII label as an A-label (`xn--`),
    /// lower-cased; `None` for one that cannot be encoded.
    pub fn idna(host: &str) -> Option<String> {
        if host.is_ascii() {
            return Some(host.to_ascii_lowercase());
        }
        let labels: Option<Vec<String>> = host
            .split('.')
            .map(|label| {
                if label.is_ascii() {
                    Some(label.to_ascii_lowercase())
                } else {
                    soyokaze::codecs::punycode::Punycode::encode(&label.to_lowercase()).map(|encoded| format!("xn--{}", encoded))
                }
            })
            .collect();
        labels.map(|labels| labels.join("."))
    }

    /// The port, or the scheme's default.
    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| soyokaze::URL::default_port(&self.scheme))
    }

    /// The host as written in a URL: IPv6 in brackets.
    pub fn host_literal(&self) -> String {
        if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() }
    }

    /// The URL without credentials, as curl shows it in `url_effective`.
    pub fn url(&self) -> String {
        if self.scheme == "file" {
            return format!("file://{}", self.target);
        }
        let port = match self.port {
            Some(port) if port != soyokaze::URL::default_port(&self.scheme) => format!(":{}", port),
            _ => String::new(),
        };
        format!("{}://{}{}{}", self.scheme, self.host_literal(), port, self.target)
    }

    /// Adds `pairs` (already encoded, joined with `&`) to the query.
    pub fn add_query(&mut self, pairs: &str) {
        if pairs.is_empty() {
            return;
        }
        if self.target.contains('?') {
            if !self.target.ends_with('?') && !self.target.ends_with('&') {
                self.target.push('&');
            }
        } else {
            self.target.push('?');
        }
        self.target.push_str(pairs);
    }

    /// The URL an `ipfs://CID/path` or `ipns://NAME/path` URL is fetched
    /// through: `GATEWAY/ipfs/CID/path`. The gateway is `--ipfs-gateway`,
    /// else `$IPFS_GATEWAY`, else the first line of `~/.ipfs/gateway`.
    ///
    /// # Errors
    ///
    /// [`Failure::FILE_COULDNT_READ_FILE`] when no gateway is configured.
    pub fn ipfs(&self, gateway: Option<&str>) -> Result<String, Failure> {
        let configured = gateway.map(str::to_string).or_else(|| std::env::var("IPFS_GATEWAY").ok()).or_else(|| {
            let home = std::env::var_os("IPFS_PATH")
                .map(std::path::PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".ipfs")))?;
            std::fs::read_to_string(home.join("gateway")).ok().and_then(|text| text.lines().next().map(str::to_string))
        });
        let Some(gateway) = configured else {
            return Err(Failure::new(Failure::FILE_COULDNT_READ_FILE, "--ipfs-gateway argument required"));
        };
        Ok(format!("{}/{}/{}{}", gateway.trim_end_matches('/'), self.scheme, self.host, if self.target == "/" { "" } else { &self.target }))
    }
}
