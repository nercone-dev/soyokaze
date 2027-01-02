//! Cookies.
//!
//! [`Cookie`] and [`SetCookie`] are the two sides of the exchange — what a
//! client sends and what a server sets — and [`CookieJar`] is the client-side
//! store that turns one into the other across requests. Which domains no
//! cookie may be scoped to is [`PublicSuffixes`]' to say: the
//! [`BundledSuffixes`] built into the crate by default (the `psl` feature),
//! [`SingleLabel`] without it, or a [`PublicSuffixList`] the caller supplies.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::codecs::date::{Civil, HTTPDate};
use crate::codecs::punycode::Punycode;
use crate::errors::Error;
use crate::helpers::scan::Scan;
use crate::helpers::sync::Lock;
use crate::types::{Limits, URL};

/// The `SameSite` attribute of a cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// Never sent on a cross-site request.
    Strict,
    /// Sent on a cross-site request only when it is a top-level navigation.
    Lax,
    /// Sent on every cross-site request; browsers require `Secure` alongside it.
    None,
}

impl SameSite {
    /// The attribute value as it belongs in a `Set-Cookie` field.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }

    /// Reads an attribute value, ignoring case. `None` when it names nothing.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "lax" => Some(Self::Lax),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// The contents of a `Cookie` field: the pairs a client sends back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookie {
    /// The name and value pairs, in the order they were sent.
    pub pairs: Vec<(String, String)>,
}

impl Cookie {
    /// Whether an octet is a separator or a control, and so cannot appear in
    /// a token.
    ///
    /// A token is US-ASCII (RFC 6265 §4.1.1, by way of RFC 2616 §2.2), so an
    /// octet of 0x80 or above cannot appear in one either, though it is not a
    /// separator; [`SetCookie::build`] refuses both.
    pub fn is_separator(byte: u8) -> bool {
        byte <= 0x20 || byte == 0x7f || b"()<>@,;:\\\"/[]?={}".contains(&byte)
    }
    /// An empty set of pairs.
    pub fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    /// The value stored under this exact name, if there is one.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    /// Reads a `Cookie` field value.
    ///
    /// Pairs with no `=`, and pairs with an empty name, are skipped; where a
    /// name repeats, the first pair wins. A value wrapped in a pair of double
    /// quotes (RFC 6265 §4.1.1) loses that one pair; a quote with no partner
    /// is kept as part of the value. Parsing never fails — a malformed field yields whatever
    /// pairs could be read from it.
    ///
    /// Only spaces and tabs are taken off a name and a value (RFC 6265bis
    /// §5.6). Any other whitespace is part of them: a browser lets any origin
    /// of a site set a cookie named U+2000 and then `__Host-session`, and
    /// taking the U+2000 off would turn it into the cookie the prefix protects.
    pub fn parse(value: &str) -> Self {
        Self::parse_bytes(value.as_bytes())
    }

    /// [`Cookie::parse`] for a field value as it arrived, which need not be
    /// UTF-8.
    ///
    /// A pair that is not UTF-8 is skipped, and the others are still read: a
    /// browser sends back whatever octets a site once set, and one such
    /// cookie must not hide the session cookie beside it.
    pub fn parse_bytes(value: &[u8]) -> Self {
        let mut cookie = Self::new();
        // A set, because a peer chooses how many names there are.
        let mut seen: HashSet<&str> = HashSet::new();

        for part in value.split(|octet| *octet == b';') {
            let Some(equals) = part.iter().position(|octet| *octet == b'=') else {
                continue;
            };

            let (name, raw) = (Scan::trim_whitespace(&part[..equals]), Scan::trim_whitespace(&part[equals + 1..]));
            let (Ok(name), Ok(raw)) = (std::str::from_utf8(name), std::str::from_utf8(raw)) else {
                continue;
            };
            if name.is_empty() || !seen.insert(name) {
                continue;
            }

            let value = raw.strip_prefix('"').and_then(|inner| inner.strip_suffix('"')).unwrap_or(raw);
            cookie.pairs.push((name.to_owned(), value.to_owned()));
        }

        cookie
    }

    /// Writes the pairs back out as a `Cookie` field value.
    pub fn build(&self) -> String {
        self.pairs.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ")
    }
}

/// One `Set-Cookie` field: the cookie a server asks a client to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCookie {
    /// The cookie name, which must be a token.
    pub name: String,
    /// The cookie value.
    pub value: String,
    /// The `Expires` attribute, kept verbatim as the peer wrote it.
    pub expires: Option<String>,
    /// The `Max-Age` attribute in seconds; zero or less deletes the cookie.
    pub max_age: Option<i64>,
    /// The `Domain` attribute; absent makes the cookie host-only.
    pub domain: Option<String>,
    /// The `Path` attribute; absent defaults to [`StoredCookie::default_path`] of the request target.
    pub path: Option<String>,
    /// The `Secure` attribute, which confines the cookie to secure transports.
    pub secure: bool,
    /// The `HttpOnly` attribute, which hides the cookie from scripts.
    pub http_only: bool,
    /// The `SameSite` attribute.
    pub same_site: Option<SameSite>,
}

impl SetCookie {
    /// A cookie with no attributes set.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            expires: None,
            max_age: None,
            domain: None,
            path: None,
            secure: false,
            http_only: false,
            same_site: None,
        }
    }

    /// The same cookie, turned into one that tells the client to drop it.
    ///
    /// The value is emptied and `Max-Age=0` replaces any lifetime. The name,
    /// domain and path are kept, since they have to match those the cookie was
    /// stored under for the deletion to reach it (RFC 6265bis §5.7).
    pub fn expired(self) -> Self {
        Self { value: String::new(), expires: None, max_age: Some(0), ..self }
    }

    /// The most octets a cookie's name and value may take together, per
    /// RFC 6265bis §5.6 step 4; a longer cookie is ignored outright.
    pub const MAX_PAIR_SIZE: usize = 4096;
    /// The most octets one attribute value may take, per RFC 6265bis §5.6;
    /// a longer attribute is ignored and the cookie kept.
    pub const MAX_ATTRIBUTE_SIZE: usize = 1024;
    /// The longest lifetime a cookie may be given, in seconds: 400 days, per
    /// RFC 6265bis §5.6.1 and §5.6.2. A longer `Max-Age` or `Expires` is
    /// clamped to it.
    pub const MAX_LIFETIME: i64 = 400 * 24 * 60 * 60;

    /// Whether an octet is a control character a `Set-Cookie` field may not
    /// carry: every CTL except horizontal tab (RFC 6265bis §5.6 step 1).
    pub fn is_forbidden_octet(byte: u8) -> bool {
        (byte < 0x20 && byte != b'\t') || byte == 0x7f
    }

    /// Whether a value may be written as a cookie attribute value.
    ///
    /// Printable ASCII and space, and no `;`, which would end the attribute
    /// and let the rest of the value read as attributes of its own.
    pub fn is_attribute_value(value: &str) -> bool {
        value.len() <= Self::MAX_ATTRIBUTE_SIZE && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte) && byte != b';')
    }

    /// Reads a `Set-Cookie` field value.
    ///
    /// Attribute names are matched case-insensitively, and ones that are not
    /// recognised are ignored, as are attribute values longer than
    /// [`SetCookie::MAX_ATTRIBUTE_SIZE`], an `Expires` that is not a
    /// cookie-date and a `Max-Age` that is not an optional `-` and digits
    /// (RFC 6265bis §5.6.1, §5.6.2). Where an attribute repeats, the last
    /// that was not ignored stands (§5.7): an unrecognised `SameSite` value
    /// is the default enforcement (§5.6.7), and so replaces an earlier one.
    /// Only spaces and tabs are taken off a name or a value (§5.6).
    ///
    /// A name-value pair with no `=` is a nameless cookie: the name is
    /// empty and the whole pair is the value (RFC 6265bis §5.6 step 3).
    /// Whether a nameless cookie may be stored is for the storage model to
    /// say ([`SetCookie::admissible`]); the field itself is read as the
    /// draft reads it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the field carries a control character
    /// other than tab, or has a name and value longer than
    /// [`SetCookie::MAX_PAIR_SIZE`] together — both of which RFC 6265bis §5.6
    /// says to ignore the cookie for.
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value.bytes().any(Self::is_forbidden_octet) {
            return Err(Error::Protocol("Set-Cookie carries a control character".into()));
        }

        let whitespace = [' ', '\t'];
        let mut parts = value.split(';');

        let pair = parts.next().unwrap_or_default();
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));

        let (name, value) = (name.trim_matches(whitespace), value.trim_matches(whitespace));
        if name.len() + value.len() > Self::MAX_PAIR_SIZE {
            return Err(Error::Protocol(format!("Set-Cookie exceeds {} octets", Self::MAX_PAIR_SIZE)));
        }

        let mut cookie = Self::new(name.to_owned(), value.to_owned());

        for attribute in parts {
            let (key, raw) = match attribute.split_once('=') {
                Some((key, raw)) => (key.trim_matches(whitespace).to_ascii_lowercase(), raw.trim_matches(whitespace)),
                None => (attribute.trim_matches(whitespace).to_ascii_lowercase(), ""),
            };

            if raw.len() > Self::MAX_ATTRIBUTE_SIZE {
                continue;
            }

            match key.as_str() {
                // RFC 6265bis §5.6.1 and §5.6.2: a value that does not
                // parse is ignored, and leaves an earlier one standing.
                "expires" if Self::date(raw).is_some() => cookie.expires = Some(raw.to_owned()),
                "max-age" if let Some(age) = Self::age(raw) => cookie.max_age = Some(age),
                "domain" => cookie.domain = Some(raw.to_owned()),
                "path" => cookie.path = Some(raw.to_owned()),
                "secure" => cookie.secure = true,
                "httponly" => cookie.http_only = true,
                "samesite" => cookie.same_site = SameSite::parse(raw),
                _ => {}
            }
        }

        Ok(cookie)
    }

    /// Reads a `Max-Age` value: an optional `-` and then digits.
    ///
    /// `None` when the text is not that shape. A value too large for an `i64`
    /// saturates rather than failing.
    pub fn age(text: &str) -> Option<i64> {
        let (sign, digits) = match text.strip_prefix('-') {
            Some(rest) => (-1, rest),
            None => (1, text),
        };

        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }

        Some(sign * digits.parse::<i64>().unwrap_or(i64::MAX))
    }

    /// Reads a cookie-date, per the algorithm of RFC 6265 §5.1.1, as seconds
    /// since the Unix epoch.
    ///
    /// This is deliberately looser than an HTTP-date: servers write `Expires`
    /// in many shapes, and the RFC says how to read all of them the same way.
    /// `None` when a time, day, month or year is missing, out of range, or
    /// names a date that does not exist.
    pub fn date(text: &str) -> Option<i64> {
        fn delimiter(byte: u8) -> bool {
            matches!(byte, 0x09 | 0x20..=0x2f | 0x3b..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e)
        }

        // A run of 1..=max digits at the start of `token`, then either the end
        // or a non-digit; the value of the run.
        fn digits(token: &[u8], min: usize, max: usize) -> Option<(u32, usize)> {
            let count = token.iter().take_while(|byte| byte.is_ascii_digit()).count();
            if count < min || count > max {
                return None;
            }
            let value = token[..count].iter().fold(0u32, |sum, byte| sum * 10 + u32::from(byte - b'0'));
            Some((value, count))
        }

        fn time(token: &[u8]) -> Option<(u32, u32, u32)> {
            let (hour, used) = digits(token, 1, 2)?;
            let rest = token[used..].strip_prefix(b":")?;
            let (minute, used) = digits(rest, 1, 2)?;
            let rest = rest[used..].strip_prefix(b":")?;
            let (second, _) = digits(rest, 1, 2)?;
            Some((hour, minute, second))
        }

        let mut clock = None;
        let mut day = None;
        let mut month = None;
        let mut year = None;

        for token in text.as_bytes().split(|byte| delimiter(*byte)).filter(|token| !token.is_empty()) {
            if clock.is_none()
                && let Some(found) = time(token)
            {
                clock = Some(found);
            } else if day.is_none()
                && let Some((found, _)) = digits(token, 1, 2)
            {
                day = Some(found);
            } else if month.is_none()
                && token.len() >= 3
                && let Some(index) = HTTPDate::MONTHS.iter().position(|name| token[..3].eq_ignore_ascii_case(name.as_bytes()))
            {
                month = Some(index as u8 + 1);
            } else if year.is_none()
                && let Some((found, _)) = digits(token, 2, 4)
            {
                year = Some(found);
            }
        }

        let (hour, minute, second) = clock?;
        let (day, month, mut year) = (day?, month?, year?);

        if (70..=99).contains(&year) {
            year += 1900;
        } else if year <= 69 {
            year += 2000;
        }

        // Step 5's bounds on the day and the time of day, and step 6's date
        // that does not exist, are what `Civil::to_unix` refuses; only the
        // year's bound is the cookie-date's own.
        if year < 1601 {
            return None;
        }

        // Every field fits a u8, having at most two digits.
        let civil = Civil {
            year: i64::from(year),
            month,
            day: u8::try_from(day).ok()?,
            hour: u8::try_from(hour).ok()?,
            minute: u8::try_from(minute).ok()?,
            second: u8::try_from(second).ok()?,
        };

        civil.to_unix()
    }

    /// The cookie's lifetime in seconds from `wall`, the current time as
    /// seconds since the Unix epoch.
    ///
    /// `Max-Age` wins over `Expires` (RFC 6265 §5.3 step 3); an `Expires` that
    /// does not parse is ignored. `None` means a session cookie, zero or less
    /// means one that is already gone, and anything longer than
    /// [`SetCookie::MAX_LIFETIME`] is clamped to it.
    pub fn lifetime(&self, wall: i64) -> Option<i64> {
        let lifetime = match self.max_age {
            Some(age) => age,
            None => self.expires.as_deref().and_then(Self::date)?.saturating_sub(wall),
        };

        Some(lifetime.min(Self::MAX_LIFETIME))
    }

    /// Whether the name carries a cookie prefix, matched case-insensitively
    /// as RFC 6265bis §5.7 steps 20 and 21 do.
    pub fn prefixed(&self, prefix: &str) -> bool {
        Self::begins_with(&self.name, prefix)
    }

    /// Whether `text` begins with `prefix`, compared case-insensitively as
    /// RFC 6265bis §5.7 compares cookie prefixes.
    pub fn begins_with(text: &str, prefix: &str) -> bool {
        text.len() >= prefix.len() && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    }

    /// Whether a response from a secure origin or not may set this cookie, by
    /// the checks of RFC 6265bis §5.7 that need nothing but the cookie and
    /// the origin's security: its name and value, the `Secure` attribute
    /// and the prefixes of §4.1.3.
    ///
    /// A cookie whose name and value are both empty is refused (§5.7 step
    /// 2). A non-secure origin may not set a `Secure` cookie (§5.7 step 10).
    /// A `__Secure-` cookie must be `Secure` and come from a secure origin; a
    /// `__Host-` one must also be host-only and scoped to `/` (steps 20 and
    /// 21). A nameless cookie whose value begins with either prefix is
    /// refused (step 22): a user agent sends it as the bare value, which a
    /// server would read as a prefixed cookie that met none of the prefix's
    /// requirements.
    pub fn admissible(&self, secure_origin: bool) -> bool {
        if self.name.is_empty() && self.value.is_empty() {
            return false;
        }

        if self.name.is_empty() && (Self::begins_with(&self.value, "__Secure-") || Self::begins_with(&self.value, "__Host-")) {
            return false;
        }

        if self.secure && !secure_origin {
            return false;
        }

        if (self.prefixed("__Secure-") || self.prefixed("__Host-")) && !self.secure {
            return false;
        }

        if self.prefixed("__Host-") && (self.domain.as_deref().is_some_and(|domain| !domain.is_empty()) || self.path.as_deref() != Some("/")) {
            return false;
        }

        true
    }

    /// Writes the cookie out as a `Set-Cookie` field value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when the name is not a token, when the
    /// value carries an octet that would let it break out of the field —
    /// whitespace, a quote, a comma, a semicolon, a backslash, or anything
    /// outside printable ASCII — or when `Expires`, `Domain` or `Path` is not
    /// [`SetCookie::is_attribute_value`], which would let it smuggle in
    /// attributes of its own (`Path=/; Domain=elsewhere`).
    pub fn build(&self) -> Result<String, Error> {
        if self.name.is_empty() || self.name.bytes().any(|byte| !byte.is_ascii() || Cookie::is_separator(byte)) {
            return Err(Error::Invalid(format!("cookie name {:?} is not a token", self.name)));
        }

        if self.value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte) || b" \",;\\".contains(&byte)) {
            return Err(Error::Invalid(format!("cookie value of {:?} carries a forbidden octet", self.name)));
        }

        for (attribute, value) in [("Expires", &self.expires), ("Domain", &self.domain), ("Path", &self.path)] {
            if let Some(value) = value
                && !Self::is_attribute_value(value)
            {
                return Err(Error::Invalid(format!("cookie {attribute} of {:?} carries a forbidden octet", self.name)));
            }
        }

        if self.domain.as_deref().is_some_and(|domain| domain.contains(' ')) {
            return Err(Error::Invalid(format!("cookie Domain of {:?} carries whitespace", self.name)));
        }

        let mut out = format!("{}={}", self.name, self.value);

        if let Some(expires) = &self.expires {
            out.push_str(&format!("; Expires={expires}"));
        }

        if let Some(max_age) = self.max_age {
            out.push_str(&format!("; Max-Age={max_age}"));
        }

        if let Some(domain) = &self.domain {
            out.push_str(&format!("; Domain={domain}"));
        }

        if let Some(path) = &self.path {
            out.push_str(&format!("; Path={path}"));
        }

        if self.secure {
            out.push_str("; Secure");
        }

        if self.http_only {
            out.push_str("; HttpOnly");
        }

        if let Some(same_site) = self.same_site {
            out.push_str(&format!("; SameSite={}", same_site.as_str()));
        }

        Ok(out)
    }
}

/// Which domains are public suffixes: names under which anyone may register,
/// such as `com`, `co.uk` or `github.io`.
///
/// RFC 6265 §5.3 step 5: a cookie whose `Domain` is a public suffix would be
/// sent to every site registered under it, so a jar refuses one unless it is
/// exactly the host that set it, in which case it becomes host-only. Without
/// this, `evil.github.io` sets `Domain=github.io` and the cookie reaches
/// `victim.github.io` ("cookie tossing").
///
/// `domain` is lowercase, without a leading or trailing dot, and in the ASCII
/// (`xn--`) form hosts reach the jar in.
pub trait PublicSuffixes: Send + Sync {
    /// Whether `domain` is a public suffix.
    fn is_public_suffix(&self, domain: &str) -> bool;

    /// The registrable domain `domain` belongs to: its public suffix and the
    /// one label before it (`example.co.uk` for `www.example.co.uk`).
    ///
    /// `domain` itself when it is a public suffix or an IP address, neither
    /// of which has a label to spare; an IP address is no name under a
    /// suffix at all. The public suffix is the longest proper suffix of
    /// `domain` this type calls one, so plain and wildcard rules are
    /// answered by [`PublicSuffixes::is_public_suffix`] alone. The suffix of
    /// a name under an exception rule may be no public suffix by itself
    /// (`kawasaki.jp`, under `*.kawasaki.jp`), so a type that knows its rules
    /// answers this itself.
    fn registrable_domain<'a>(&self, domain: &'a str) -> &'a str {
        if domain.parse::<std::net::IpAddr>().is_ok() || self.is_public_suffix(domain) {
            return domain;
        }

        // Walked leftmost first, so the first public suffix found is the
        // longest; the registrable domain starts one label to its left.
        let mut start = 0;
        for (dot, _) in domain.match_indices('.') {
            if self.is_public_suffix(&domain[dot + 1..]) {
                return &domain[start..];
            }
            start = dot + 1;
        }

        domain
    }
}

/// The bound that can be drawn with no list: a single label (`com`, `local`)
/// is a public suffix, and nothing longer is.
///
/// This is the Public Suffix List's own default rule, `*`, applied alone. It
/// stops a cookie scoped to a whole top-level domain and nothing more;
/// `co.uk`- and `github.io`-shaped suffixes need a [`PublicSuffixList`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SingleLabel;

impl PublicSuffixes for SingleLabel {
    fn is_public_suffix(&self, domain: &str) -> bool {
        StoredCookie::too_broad(domain)
    }
}

/// A Public Suffix List, read from the text format published at
/// <https://publicsuffix.org/list/>.
///
/// The crate carries a copy of the list ([`BundledSuffixes`]), which a jar
/// uses by default; a list goes stale, so a caller that keeps a fresher copy
/// loads it with [`PublicSuffixList::parse`] or [`PublicSuffixList::load`]
/// and hands it to [`CookieJar::set_suffixes`].
///
/// The format, per the list's specification: one rule per line, read up to
/// the first whitespace; lines that are empty or begin with `//` carry no
/// rule; `*.` as the leftmost label makes a wildcard rule, matching any one
/// label there; `!` makes an exception, which takes priority over every
/// other rule. Rules are compared lowercased and with each non-ASCII label in
/// its Punycode form (RFC 3492), since that is the form hosts arrive in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicSuffixList {
    /// Plain rules, such as `co.uk`.
    pub rules: HashSet<String>,
    /// Wildcard rules, held without their leading `*.`: `ck` for `*.ck`.
    pub wildcards: HashSet<String>,
    /// Exception rules, held without their leading `!`: `www.ck` for `!www.ck`.
    pub exceptions: HashSet<String>,
}

impl PublicSuffixList {
    /// Reads a list in the Public Suffix List text format.
    ///
    /// Reading never fails: a line that is not a rule this format describes
    /// — a `*` anywhere but as the whole leftmost label, an empty label, a
    /// label Punycode cannot encode — is skipped, as a comment would be. The
    /// list carries the default rule `*` implicitly, so a single label is
    /// always a public suffix whatever the text says.
    pub fn parse(text: &str) -> Self {
        let mut list = Self::default();

        for line in text.lines() {
            let rule = line.split_whitespace().next().unwrap_or_default();
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }

            let (exception, rule) = match rule.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, rule),
            };
            let (wildcard, rule) = match rule.strip_prefix("*.") {
                Some(rest) if !exception => (true, rest),
                _ => (false, rule),
            };

            let Some(rule) = Self::canonical(rule) else {
                continue;
            };

            let set = match (exception, wildcard) {
                (true, _) => &mut list.exceptions,
                (false, true) => &mut list.wildcards,
                (false, false) => &mut list.rules,
            };
            set.insert(rule);
        }

        list
    }

    /// Reads a list from a file in the Public Suffix List text format.
    ///
    /// # Errors
    ///
    /// Returns the [`std::io::Error`] reading the file failed with, including
    /// one of kind [`std::io::ErrorKind::InvalidData`] when it is not UTF-8.
    pub fn load(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    /// A rule's text in the form hosts are compared in: lowercase, each
    /// non-ASCII label in Punycode. `None` for a rule with an empty label or
    /// a `*` left in it, which this format does not allow.
    pub fn canonical(rule: &str) -> Option<String> {
        let rule = rule.trim_end_matches('.');
        let mut out = String::with_capacity(rule.len());

        for label in rule.split('.') {
            if label.is_empty() || label.contains('*') {
                return None;
            }

            if !out.is_empty() {
                out.push('.');
            }

            if label.is_ascii() {
                out.push_str(&label.to_ascii_lowercase());
            } else {
                out.push_str("xn--");
                out.push_str(&Punycode::encode(&label.to_lowercase())?);
            }
        }

        Some(out)
    }

    /// The public suffix of `domain`, as the list's algorithm finds it.
    ///
    /// Every rule matching `domain` is noted; an exception rule prevails
    /// over the rest, and otherwise the rule with the most labels does; with
    /// none, the default rule `*` does. An exception rule loses its leftmost
    /// label. The suffix is the part of `domain` the prevailing rule covers.
    /// `domain` is taken as [`PublicSuffixes`] describes.
    pub fn public_suffix<'a>(&self, domain: &'a str) -> &'a str {
        Self::suffix_with(domain, |suffix| self.rules.contains(suffix), |suffix| self.wildcards.contains(suffix), |suffix| self.exceptions.contains(suffix))
    }

    /// [`PublicSuffixList::public_suffix`] over rules held any way: `rule`,
    /// `wildcard` and `exception` say whether a plain rule, a wildcard rule
    /// (without its `*.`) or an exception rule (without its `!`) is exactly
    /// the text given.
    pub fn suffix_with(domain: &str, rule: impl Fn(&str) -> bool, wildcard: impl Fn(&str) -> bool, exception_rule: impl Fn(&str) -> bool) -> &str {
        // Where each label begins, leftmost first.
        let starts: Vec<usize> = std::iter::once(0).chain(domain.match_indices('.').map(|(index, _)| index + 1)).collect();

        let mut longest: Option<usize> = None;
        let mut exception: Option<usize> = None;

        for (label, &start) in starts.iter().enumerate() {
            let suffix = &domain[start..];

            // `!rule` prevails, less its leftmost label.
            if exception.is_none() && exception_rule(suffix) {
                exception = Some(starts.get(label + 1).copied().unwrap_or(domain.len()));
            }

            // `*.rule` covers one label more than `rule`, if there is one,
            // so it is asked first: with both present it has more labels.
            let covered = if label > 0 && wildcard(suffix) {
                Some(starts[label - 1])
            } else if rule(suffix) {
                Some(start)
            } else {
                None
            };

            // Walked leftmost first, so the first match has the most labels.
            if longest.is_none() {
                longest = covered;
            }
        }

        // With no rule matching, the default rule `*` covers the last label.
        let start = exception.or(longest).unwrap_or_else(|| starts.last().copied().unwrap_or(0));
        &domain[start..]
    }
}

impl PublicSuffixList {
    /// The registrable domain of `domain` ([`PublicSuffixes::registrable_domain`])
    /// given its public `suffix`: one label more.
    ///
    /// One walk of the rules finds the suffix, where asking about each
    /// parent of `domain` in turn would take a walk for each.
    pub fn above<'a>(domain: &'a str, suffix: &str) -> &'a str {
        let rest = &domain[..domain.len() - suffix.len()];
        if rest.is_empty() || domain.parse::<std::net::IpAddr>().is_ok() {
            return domain;
        }

        let label = rest.strip_suffix('.').unwrap_or(rest).rfind('.').map_or(0, |dot| dot + 1);
        &domain[label..]
    }
}

impl PublicSuffixes for PublicSuffixList {
    fn is_public_suffix(&self, domain: &str) -> bool {
        !domain.is_empty() && self.public_suffix(domain).len() == domain.len()
    }

    fn registrable_domain<'a>(&self, domain: &'a str) -> &'a str {
        Self::above(domain, self.public_suffix(domain))
    }
}

/// The copy of the Public Suffix List built into the crate, which a
/// [`CookieJar`] uses by default.
///
/// The rules are held as three sorted, newline-joined strings — plain,
/// wildcard and exception — in read-only data, and searched by binary
/// search, so the list costs no allocation and no start-up work: about 110
/// KiB of the binary, and nothing on the heap. They are generated from a
/// copy of the list by `tools/public_suffix_list.py`; [`BundledSuffixes::DATE`]
/// and [`BundledSuffixes::SOURCE`] say which copy. The rules are the Public
/// Suffix List's, under the Mozilla Public License 2.0.
///
/// Built without the `psl` feature, the crate carries no rules:
/// [`BundledSuffixes::AVAILABLE`] is `false`, and the type answers as
/// [`SingleLabel`] does — the default rule `*` alone. A jar then starts
/// with [`SingleLabel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BundledSuffixes;

// The constants of the list, generated by `tools/public_suffix_list.py`.
include!("data/public_suffix_list.rs");

#[cfg(not(feature = "psl"))]
impl BundledSuffixes {
    /// Where the list was taken from: nowhere, without the `psl` feature.
    pub const SOURCE: &str = "";
    /// The date of the copy: none, without the `psl` feature.
    pub const DATE: &str = "";
    /// The SHA-256 of the copy: none, without the `psl` feature.
    pub const SHA256: &str = "";
    /// No plain rules, without the `psl` feature.
    pub const RULES: &str = "";
    /// No wildcard rules, without the `psl` feature.
    pub const WILDCARDS: &str = "";
    /// No exception rules, without the `psl` feature.
    pub const EXCEPTIONS: &str = "";

    /// Whether the crate was built with the list.
    pub const AVAILABLE: bool = false;
}

impl BundledSuffixes {
    /// Whether `key` is one of the lines of `sorted`, a string of lines
    /// joined by `\n` in ascending byte order with none empty.
    ///
    /// A binary search over the octets: each probe backs up to the start of
    /// the line it lands in and compares that line, so no index of the
    /// lines is ever built.
    pub fn contains(sorted: &str, key: &str) -> bool {
        let octets = sorted.as_bytes();
        // Both ends always sit on a line's start (or the end of the text).
        let (mut low, mut high) = (0usize, octets.len());

        while low < high {
            let middle = low + (high - low) / 2;
            let start = octets[low..middle].iter().rposition(|&octet| octet == b'\n').map_or(low, |index| low + index + 1);
            let end = octets[middle..high].iter().position(|&octet| octet == b'\n').map_or(high, |index| middle + index);

            match sorted[start..end].cmp(key) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => low = end + 1,
                std::cmp::Ordering::Greater => high = start,
            }
        }

        false
    }

    /// The public suffix of `domain`, as [`PublicSuffixList::public_suffix`]
    /// finds it, over the built-in rules.
    pub fn public_suffix(domain: &str) -> &str {
        PublicSuffixList::suffix_with(
            domain,
            |suffix| Self::contains(Self::RULES, suffix),
            |suffix| Self::contains(Self::WILDCARDS, suffix),
            |suffix| Self::contains(Self::EXCEPTIONS, suffix),
        )
    }

    /// What a [`CookieJar`] starts with: the built-in list with the `psl`
    /// feature, [`SingleLabel`] without it.
    pub fn default_suffixes() -> Arc<dyn PublicSuffixes> {
        match Self::AVAILABLE {
            true => Arc::new(Self),
            false => Arc::new(SingleLabel),
        }
    }
}

impl PublicSuffixes for BundledSuffixes {
    fn is_public_suffix(&self, domain: &str) -> bool {
        !domain.is_empty() && Self::public_suffix(domain).len() == domain.len()
    }

    fn registrable_domain<'a>(&self, domain: &'a str) -> &'a str {
        PublicSuffixList::above(domain, Self::public_suffix(domain))
    }
}

/// A cookie as a [`CookieJar`] holds it, with its attributes resolved.
///
/// A stored cookie differs from the [`SetCookie`] it came from in that the
/// domain and path have been filled in from the request when the server left
/// them out, and the lifetime has become a deadline on the local clock.
#[derive(Debug, Clone)]
pub struct StoredCookie {
    /// The cookie name.
    pub name: String,
    /// The cookie value.
    pub value: String,
    /// The domain this cookie belongs to, lowercased and without a leading dot.
    pub domain: String,
    /// Whether the cookie is confined to exactly `domain` rather than its subdomains.
    pub host_only: bool,
    /// The path prefix this cookie is scoped to.
    pub path: String,
    /// Whether the cookie may only travel over a secure transport.
    pub secure: bool,
    /// When the cookie expires; `None` makes it last as long as the jar does.
    pub expires: Option<Instant>,
}

impl StoredCookie {
    /// Whether a request target falls under a cookie's path.
    ///
    /// The two match when they are equal, or when the target continues past the
    /// cookie path at a `/` boundary.
    pub fn path_matches(target: &str, cookie_path: &str) -> bool {
        let request_path = target.split(['?', '#']).next().unwrap_or("/");
        if request_path == cookie_path {
            return true;
        }
        if let Some(rest) = request_path.strip_prefix(cookie_path) {
            return cookie_path.ends_with('/') || rest.starts_with('/');
        }
        false
    }

    /// Whether a host falls under a cookie's domain, per RFC 6265 §5.1.3.
    ///
    /// The two match when they are identical, or when the host continues past
    /// the domain at a `.` boundary. An IP address matches only itself, since
    /// `1.2.3.4` is not a subdomain of `2.3.4`.
    pub fn domain_matches(host: &str, domain: &str) -> bool {
        if host == domain {
            return true;
        }

        // Whether the host is an address is asked last: it takes the
        // longest, and a jar asks this of every cookie it holds.
        !domain.is_empty()
            && host.len() > domain.len()
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
            && host.ends_with(domain)
            && host.parse::<std::net::IpAddr>().is_err()
    }

    /// Whether a domain is broad enough that no one host may claim it.
    ///
    /// A cookie scoped to a bare `com` would travel to every host under it, so
    /// a `Domain` naming one label and nothing else is refused. This is the
    /// bound that can be drawn without a public suffix list, which would be a
    /// table this crate does not carry and a network fetch it does not make;
    /// it stops the whole-registry case and leaves `example.co.uk`-shaped
    /// registries to a caller that ships a list of its own.
    pub fn too_broad(domain: &str) -> bool {
        !domain.contains('.')
    }

    /// The domain and host-only flag a cookie is stored under.
    ///
    /// `attribute` is the `Domain` the server asked for, and `host` the host
    /// the response came from, already lowercased. `None` means the cookie
    /// must be ignored entirely. RFC 6265 §5.3:
    ///
    /// - step 5: a `Domain` that `suffixes` calls a public suffix is refused,
    ///   unless it is the request host itself, in which case the cookie
    ///   becomes host-only — it may then reach that one host and nothing
    ///   under it;
    /// - step 6: a `Domain` the request host does not domain-match is
    ///   refused, which is what stops a server setting cookies for hosts
    ///   that are not its own.
    ///
    /// One leading dot is dropped from `Domain`, as RFC 6265 §5.2.3 says;
    /// a second one stays, and leaves a domain no host matches.
    ///
    /// A `Domain` ending in the root dot is refused too. `com.` names the
    /// same zone as `com`, but carries a dot, so it would pass the
    /// single-label rule, and its empty last label matches no public suffix
    /// rule; taking it would let any host under `com.` set a cookie for all
    /// of them.
    pub fn scope(host: &str, attribute: Option<&str>, suffixes: &dyn PublicSuffixes) -> Option<(String, bool)> {
        let domain = attribute
            .map(|domain| domain.trim())
            .map(|domain| domain.strip_prefix('.').unwrap_or(domain).to_ascii_lowercase())
            .filter(|domain| !domain.is_empty());

        let Some(domain) = domain else {
            return Some((host.to_owned(), true));
        };

        if domain.ends_with('.') {
            return None;
        }

        if suffixes.is_public_suffix(&domain) {
            return (domain == host).then_some((domain, true));
        }

        if !Self::domain_matches(host, &domain) {
            return None;
        }

        Some((domain, false))
    }

    /// The path a cookie takes when the server sets no `Path` attribute: the
    /// request target up to, but not including, its last `/`.
    pub fn default_path(target: &str) -> String {
        let path = target.split(['?', '#']).next().unwrap_or("/");
        match path.rfind('/') {
            Some(0) | None => "/".to_owned(),
            Some(index) => path[..index].to_owned(),
        }
    }
    /// Whether this cookie belongs on a request for `url` at `now`.
    ///
    /// The cookie has to be unexpired, allowed on the transport, and matched
    /// by both domain and path.
    pub fn matches(&self, url: &URL, now: Instant) -> bool {
        if self.expires.is_some_and(|expiry| expiry <= now) {
            return false;
        }

        if self.secure && !url.is_secure() {
            return false;
        }

        let lowered;
        let host = if url.host.bytes().any(|byte| byte.is_ascii_uppercase()) {
            lowered = url.host.to_ascii_lowercase();
            lowered.as_str()
        } else {
            url.host.as_str()
        };
        let domain_ok = match self.host_only {
            true => host == self.domain,
            false => Self::domain_matches(host, &self.domain),
        };

        domain_ok && Self::path_matches(&url.target, &self.path)
    }
}

/// The ceilings a [`CookieJar`] keeps itself under.
///
/// A jar's own, so a jar can be built and reasoned about without the rest of
/// the crate: nothing here is a protocol setting, and no protocol setting is
/// here. [`Limits`] converts into one for a caller configuring everything at
/// once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieLimits {
    /// The number of cookies one jar may hold across all origins: 3000 by
    /// default, the least RFC 6265 §6.1 asks a user agent to keep in all.
    pub max_cookies: u32,
    /// The number of cookies one jar may hold for a single registrable
    /// domain ([`PublicSuffixes::registrable_domain`]): `example.com`,
    /// `www.example.com` and `a.b.example.com` share one allowance.
    ///
    /// Counted by registrable domain rather than by the exact `Domain` a
    /// cookie was stored under, since one party holds every name under its
    /// registrable domain: counted per name, a wildcard DNS entry would give
    /// it as many allowances as it cares to make up. 50 by default, the
    /// least RFC 6265 §6.1 asks a user agent to keep per domain.
    pub max_cookies_per_domain: u16,
}

impl Default for CookieLimits {
    fn default() -> Self {
        Self { max_cookies: 3000, max_cookies_per_domain: 50 }
    }
}

impl From<Limits> for CookieLimits {
    fn from(limits: Limits) -> Self {
        Self { max_cookies: limits.max_cookies, max_cookies_per_domain: limits.max_cookies_per_domain }
    }
}

/// A client-side cookie store.
///
/// The jar is shared and internally locked, so a [`Client`] can hand the same
/// jar to every request it makes. Its size is bounded by
/// [`CookieLimits::max_cookies`] and [`CookieLimits::max_cookies_per_domain`];
/// see [`CookieJar::evict`] for which cookie gives way when one is reached.
///
/// Which `Domain` attributes it refuses as public suffixes is
/// [`CookieJar::suffixes`]; [`BundledSuffixes`] (or [`SingleLabel`] without
/// the `psl` feature) unless the caller supplies a [`PublicSuffixList`].
///
/// [`Client`]: crate::api::client::Client
pub struct CookieJar {
    /// The cookies held, in the order they were stored.
    pub entries: Mutex<Vec<StoredCookie>>,
    /// The ceilings the jar keeps itself under.
    pub limits: CookieLimits,
    /// What decides which domains are public suffixes (RFC 6265 §5.3 step 5).
    ///
    /// Behind a lock so a jar already shared — a [`Client`]'s — can be given
    /// a list; see [`CookieJar::set_suffixes`]. Cookies already stored are
    /// not re-examined.
    ///
    /// [`Client`]: crate::api::client::Client
    pub suffixes: Mutex<Arc<dyn PublicSuffixes>>,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieJar").field("entries", &self.entries).field("limits", &self.limits).finish_non_exhaustive()
    }
}

impl CookieJar {
    /// Makes room for one more cookie in `domain`.
    ///
    /// Drops the oldest cookies of `domain`'s registrable domain
    /// ([`PublicSuffixes::registrable_domain`] by `suffixes`) until it is
    /// under [`CookieLimits::max_cookies_per_domain`], and then, while the
    /// jar is not under [`CookieLimits::max_cookies`], the oldest cookie of
    /// whichever registrable domain holds the most (the one holding the
    /// oldest cookie among those that tie). A ceiling of zero empties the
    /// domain or the jar and keeps nothing, rather than looking for one more
    /// entry to drop than there are; whether anything may be stored after
    /// that is [`CookieJar::holds`].
    ///
    /// Taking the global excess from the largest group, not from the oldest
    /// cookies overall, is what keeps one party from pushing every other
    /// site's cookies out: a host under a wildcard DNS entry can make up as
    /// many names as it likes, but they all count against it.
    pub fn evict(entries: &mut Vec<StoredCookie>, domain: &str, limits: &CookieLimits, suffixes: &dyn PublicSuffixes) {
        let room = CookieLimits { max_cookies: limits.max_cookies.saturating_sub(1), max_cookies_per_domain: limits.max_cookies_per_domain.saturating_sub(1) };
        Self::hold(entries, domain, &room, suffixes, false);
    }

    /// Holds the jar to `limits` by the rule [`CookieJar::evict`] describes.
    /// With `added`, cookies of `domain`'s registrable domain were just put
    /// at the end. Room is made for all of them together, first under the
    /// domain's own limit and then under the jar's, so that the suffix list
    /// is asked about each domain held only once.
    fn hold(entries: &mut Vec<StoredCookie>, domain: &str, limits: &CookieLimits, suffixes: &dyn PublicSuffixes, added: bool) {
        let group = suffixes.registrable_domain(domain);
        // Only a domain under the group's name can belong to it, so the
        // suffix list is asked about those alone.
        let member = |stored: &StoredCookie| StoredCookie::domain_matches(&stored.domain, group) && suffixes.registrable_domain(&stored.domain) == group;

        let held = entries.iter().filter(|stored| member(stored)).count();
        let room = limits.max_cookies_per_domain as usize;
        if held > room {
            let mut excess = held - room;
            entries.retain(|stored| {
                let oldest = excess > 0 && member(stored);
                excess -= usize::from(oldest);
                !oldest
            });
        }

        let room = limits.max_cookies as usize;
        if entries.len() <= room {
            return;
        }
        if room == 0 {
            entries.clear();
            return;
        }

        // Each domain's group is looked up once, and is a number from there:
        // the loop below reads them many times over.
        let mut known: HashMap<&str, usize> = HashMap::new();
        let mut numbers: HashMap<&str, usize> = HashMap::new();
        let mut sizes: Vec<usize> = Vec::new();
        let mut groups: Vec<usize> = Vec::with_capacity(entries.len());
        // The entries counted so far; those past it have yet to come.
        let mut settled = if added { room } else { entries.len() };
        for (index, stored) in entries.iter().enumerate() {
            let group = *known.entry(stored.domain.as_str()).or_insert_with(|| {
                *numbers.entry(suffixes.registrable_domain(&stored.domain)).or_insert_with(|| {
                    sizes.push(0);
                    sizes.len() - 1
                })
            });
            sizes[group] += usize::from(index < settled);
            groups.push(group);
        }

        let mut doomed = vec![false; entries.len()];
        for _ in room..entries.len() {
            let largest = sizes.iter().copied().max().unwrap_or(0);
            // The first index of a largest group is that group's oldest
            // cookie, and the oldest among the groups that tie.
            let Some(index) = (0..settled).find(|&index| !doomed[index] && sizes[groups[index]] == largest) else {
                break;
            };
            doomed[index] = true;
            sizes[groups[index]] -= 1;
            if let Some(&group) = groups.get(settled) {
                sizes[group] += 1;
                settled += 1;
            }
        }

        let mut index = 0;
        entries.retain(|_| {
            let keep = !doomed[index];
            index += 1;
            keep
        });
    }

    /// Whether the jar may hold anything at all.
    ///
    /// A [`CookieLimits::max_cookies`] or [`CookieLimits::max_cookies_per_domain`]
    /// of zero turns the jar off: no domain may hold a cookie, so nothing is
    /// stored, and nothing is ever sent back.
    pub fn holds(limits: &CookieLimits) -> bool {
        limits.max_cookies > 0 && limits.max_cookies_per_domain > 0
    }

    /// An empty jar with the default [`CookieLimits`], refusing the public
    /// suffixes [`BundledSuffixes::default_suffixes`] names.
    pub fn new() -> Self {
        Self { entries: Mutex::new(Vec::new()), limits: CookieLimits::default(), suffixes: Mutex::new(BundledSuffixes::default_suffixes()) }
    }

    /// The same jar, deciding public suffixes with `suffixes`.
    pub fn with_suffixes(self, suffixes: Arc<dyn PublicSuffixes>) -> Self {
        *Lock::on(&self.suffixes) = suffixes;
        self
    }

    /// Decides public suffixes with `suffixes` from now on.
    ///
    /// Takes `&self` so a jar that is already shared can be given a list.
    /// Cookies stored before are kept as they are.
    pub fn set_suffixes(&self, suffixes: Arc<dyn PublicSuffixes>) {
        *Lock::on(&self.suffixes) = suffixes;
    }

    /// What decides public suffixes now.
    pub fn suffixes(&self) -> Arc<dyn PublicSuffixes> {
        Lock::on(&self.suffixes).clone()
    }

    /// The same jar, bounded by `limits`.
    pub fn with_limits(mut self, limits: impl Into<CookieLimits>) -> Self {
        self.limits = limits.into();
        self
    }

    /// Whether a non-secure response may store `name` at `domain` and `path`.
    ///
    /// RFC 6265bis §5.7 step 16 ("Leave Secure Cookies Alone"): a response
    /// from a non-secure origin may not set a cookie that would shadow,
    /// overwrite or delete a `Secure` one of the same name whose domain and
    /// path overlap it. Without this, anyone on the path of one plaintext
    /// request can fix or destroy a session that only ever travels over TLS.
    pub fn shadows_secure(entries: &[StoredCookie], name: &str, domain: &str, path: &str) -> bool {
        entries.iter().any(|stored| {
            stored.secure
                && stored.name == name
                && (StoredCookie::domain_matches(domain, &stored.domain) || StoredCookie::domain_matches(&stored.domain, domain))
                && StoredCookie::path_matches(path, &stored.path)
        })
    }

    /// The current time as seconds since the Unix epoch, which an `Expires`
    /// date is measured against.
    pub fn wall_clock() -> i64 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        }
    }

    /// Takes in the `Set-Cookie` values a response for `url` carried.
    ///
    /// A cookie replaces any it shares a name, domain, host-only flag and
    /// path with, and takes over its creation time (RFC 6265bis §5.7 step 23), which the jar keeps
    /// as the order of its entries: the new one goes where the old one was,
    /// and is sent in the same place among cookies of equal path length. One
    /// whose `Max-Age` or `Expires` has already passed deletes rather than
    /// stores.
    /// Values that do not parse, ones whose `Domain` names a host the response
    /// did not come from or a public suffix (see [`StoredCookie::scope`] and
    /// [`CookieJar::suffixes`]), and ones a response of
    /// this security may not set (see [`SetCookie::admissible`] and
    /// [`CookieJar::shadows_secure`]) are skipped rather than failing the
    /// whole batch.
    pub fn learn(&self, url: &URL, values: &[&str], now: Instant) {
        let host = url.host.to_ascii_lowercase();
        let secure_origin = url.is_secure();
        let wall = Self::wall_clock();
        let suffixes = self.suffixes();
        let mut entries = Lock::on(&self.entries);
        let mut added = false;

        for value in values {
            let Ok(cookie) = SetCookie::parse(value) else {
                continue;
            };

            if !cookie.admissible(secure_origin) {
                continue;
            }

            let Some((domain, host_only)) = StoredCookie::scope(&host, cookie.domain.as_deref(), suffixes.as_ref()) else {
                continue;
            };
            let path = match cookie.path.as_deref() {
                Some(path) if path.starts_with('/') => path.to_owned(),
                _ => StoredCookie::default_path(&url.target),
            };

            if !secure_origin && Self::shadows_secure(&entries, &cookie.name, &domain, &path) {
                continue;
            }

            let lifetime = cookie.lifetime(wall);
            let expired = lifetime.is_some_and(|seconds| seconds <= 0);
            let expires = lifetime.and_then(|seconds| now.checked_add(Duration::from_secs(seconds.max(0) as u64)));

            // RFC 6265bis §5.7 step 23: the cookie replaced is the one with
            // the same name, domain, host-only flag and path; a host-only
            // cookie and a domain cookie of the same domain are two cookies.
            let old =
                entries.iter().position(|stored| stored.name == cookie.name && stored.domain == domain && stored.host_only == host_only && stored.path == path);

            if expired || !Self::holds(&self.limits) {
                if let Some(old) = old {
                    entries.remove(old);
                }
                continue;
            }

            let stored = StoredCookie { name: cookie.name, value: cookie.value, domain, host_only, path, secure: cookie.secure, expires };

            // Replacing takes up no more room than the old cookie did.
            if let Some(old) = old {
                entries[old] = stored;
                continue;
            }

            entries.push(stored);
            added = true;
        }

        // Once for the whole response: making room asks the suffix list
        // about every domain in a full jar. Every cookie added is of the
        // host's own registrable domain.
        if added {
            entries.retain(|stored| !stored.expires.is_some_and(|expiry| expiry <= now));
            Self::hold(&mut entries, &host, &self.limits, suffixes.as_ref(), true);
        }
    }

    /// The `Cookie` field value for a request to `url`, if any cookie matches.
    pub fn cookie(&self, url: &URL, now: Instant) -> Option<String> {
        let entries = Lock::on(&self.entries);
        let mut matched: Vec<&StoredCookie> = entries.iter().filter(|cookie| cookie.matches(url, now)).collect();

        if matched.is_empty() {
            return None;
        }

        // Longer paths first, and among equals the earlier stored first, per
        // RFC 6265 §5.4 step 2; the sort is stable, so storage order holds.
        matched.sort_by_key(|cookie| std::cmp::Reverse(cookie.path.len()));

        let size = matched.iter().map(|cookie| cookie.name.len() + cookie.value.len() + 3).sum();
        let mut out = String::with_capacity(size);
        // RFC 6265bis §5.8.3 step 6: a nameless cookie is written as its
        // value alone, with no `=`.
        for cookie in matched {
            if !out.is_empty() {
                out.push_str("; ");
            }
            if !cookie.name.is_empty() {
                out.push_str(&cookie.name);
                out.push('=');
            }
            out.push_str(&cookie.value);
        }

        Some(out)
    }

    /// Drops every cookie that has expired by `now`.
    pub fn prune(&self, now: Instant) {
        Lock::on(&self.entries).retain(|cookie| !cookie.expires.is_some_and(|expiry| expiry <= now));
    }
}
