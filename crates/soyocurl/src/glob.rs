//! URL globbing (curl's `src/tool_urlglob.c`).
//!
//! A URL may hold sets, `{one,two,three}`, and ranges, `[1-100]`,
//! `[001-100]` (padded to the width of the first number), `[a-z]`, with an
//! optional step (`[1-100:10]`). Each turns the URL into one URL per
//! combination, the last part changing fastest. A set or range may be named
//! (`{<name>a,b}`); `-o` can then refer to a part by number (`#1`) or name
//! (`#<name>`). `\{`, `\}`, `\[` and `\]` stand for themselves, and an IPv6
//! literal in brackets is left alone.

/// One part of a globbed URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlobPart {
    /// Text taken as it is.
    Fixed(String),
    /// `{a,b,c}`.
    Set {
        /// The elements.
        elements: Vec<String>,
        /// Its name, if given.
        name: Option<String>,
    },
    /// `[a-z:step]`.
    Letters {
        /// The first letter.
        first: u8,
        /// The last letter.
        last: u8,
        /// The step.
        step: u8,
        /// Its name, if given.
        name: Option<String>,
    },
    /// `[min-max:step]`.
    Numbers {
        /// The first number.
        first: u64,
        /// The last number.
        last: u64,
        /// The step.
        step: u64,
        /// The width to pad to with zeros, or 0.
        width: usize,
        /// Its name, if given.
        name: Option<String>,
    },
}

impl GlobPart {
    /// How many values it takes.
    pub fn count(&self) -> u64 {
        match self {
            GlobPart::Fixed(_) => 1,
            GlobPart::Set { elements, .. } => elements.len() as u64,
            GlobPart::Letters { first, last, step, .. } => u64::from((last - first) / step) + 1,
            GlobPart::Numbers { first, last, step, .. } => (last - first) / step + 1,
        }
    }

    /// Its value at `index`.
    pub fn value(&self, index: u64) -> String {
        match self {
            GlobPart::Fixed(text) => text.clone(),
            GlobPart::Set { elements, .. } => elements[index as usize].clone(),
            GlobPart::Letters { first, step, .. } => char::from(first + (index as u8) * step).to_string(),
            GlobPart::Numbers { first, step, width, .. } => format!("{:0width$}", first + index * step, width = *width),
        }
    }

    /// Its name, if it has one.
    pub fn name(&self) -> Option<&str> {
        match self {
            GlobPart::Fixed(_) => None,
            GlobPart::Set { name, .. } | GlobPart::Letters { name, .. } | GlobPart::Numbers { name, .. } => name.as_deref(),
        }
    }
}

/// Why a glob could not be read, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobError {
    /// What is wrong, as curl says it.
    pub message: &'static str,
    /// The position in the URL.
    pub position: usize,
}

/// A parsed URL pattern.
#[derive(Clone, Debug)]
pub struct URLGlob {
    /// Its parts, in order.
    pub parts: Vec<GlobPart>,
}

impl URLGlob {
    /// The most elements one set may hold.
    pub const MAX_SET: usize = 100_000;
    /// The longest glob name.
    pub const MAX_NAME: usize = 64;

    /// Reads a URL pattern.
    ///
    /// # Errors
    ///
    /// The first malformed set or range, as curl reports it.
    pub fn parse(pattern: &str) -> Result<URLGlob, GlobError> {
        let bytes = pattern.as_bytes();
        let mut parts = Vec::new();
        let mut position = 0;
        let mut total: u64 = 1;
        let mut names: Vec<String> = Vec::new();
        while position < bytes.len() {
            let mut literal: Vec<u8> = Vec::new();
            while position < bytes.len() && bytes[position] != b'{' {
                if bytes[position] == b'[' {
                    let skip = URLGlob::literal_brackets(&bytes[position..]);
                    if skip > 0 {
                        literal.extend_from_slice(&bytes[position..position + skip]);
                        position += skip;
                        continue;
                    }
                    break;
                }
                if bytes[position] == b'}' || bytes[position] == b']' {
                    return Err(GlobError { message: "unmatched close brace/bracket", position });
                }
                if bytes[position] == b'\\' && matches!(bytes.get(position + 1), Some(b'{' | b'[' | b'}' | b']')) {
                    position += 1;
                }
                literal.push(bytes[position]);
                position += 1;
            }
            if !literal.is_empty() {
                parts.push(GlobPart::Fixed(String::from_utf8_lossy(&literal).into_owned()));
                continue;
            }
            if position >= bytes.len() {
                break;
            }
            let set = bytes[position] == b'{';
            position += 1;
            let mut name = None;
            if bytes.get(position) == Some(&b'<')
                && let Some(close) = bytes[position + 1..].iter().position(|b| *b == b'>')
                && close <= URLGlob::MAX_NAME
            {
                let candidate = String::from_utf8_lossy(&bytes[position + 1..position + 1 + close]).into_owned();
                if names.contains(&candidate) {
                    return Err(GlobError { message: "Duplicate glob name", position });
                }
                names.push(candidate.clone());
                name = Some(candidate);
                position += close + 2;
            }
            let part = if set { URLGlob::set(bytes, &mut position, name)? } else { URLGlob::range(bytes, &mut position, name)? };
            total = total.checked_mul(part.count()).ok_or(GlobError { message: "range overflow", position })?;
            parts.push(part);
        }
        Ok(URLGlob { parts })
    }

    /// The length of a `[...]` at the start of `bytes` that is not a range
    /// but an IPv6 literal or `[]`, or 0.
    fn literal_brackets(bytes: &[u8]) -> usize {
        if bytes.get(1) == Some(&b']') {
            return 2;
        }
        let Some(close) = bytes.iter().position(|b| *b == b']') else { return 0 };
        let inside = &bytes[1..close];
        if inside.len() < 2 || inside.len() >= 128 || !inside.contains(&b':') {
            return 0;
        }
        let (address, zone) = match inside.iter().position(|b| *b == b'%') {
            Some(index) => (&inside[..index], Some(&inside[index + 1..])),
            None => (inside, None),
        };
        let parsed = std::str::from_utf8(address).ok().and_then(|text| text.parse::<std::net::Ipv6Addr>().ok());
        if parsed.is_none() || zone.is_some_and(|zone| zone.is_empty()) {
            return 0;
        }
        close + 1
    }

    /// Reads a set after its `{`.
    fn set(bytes: &[u8], position: &mut usize, name: Option<String>) -> Result<GlobPart, GlobError> {
        let start = *position;
        let mut elements = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        loop {
            let Some(&byte) = bytes.get(*position) else {
                return Err(GlobError { message: "unmatched brace", position: *position });
            };
            match byte {
                b'{' | b'[' => return Err(GlobError { message: "nested brace", position: *position }),
                b']' => return Err(GlobError { message: "unexpected close bracket", position: *position }),
                b'}' | b',' => {
                    if byte == b'}' && *position == start {
                        return Err(GlobError { message: "empty string within braces", position: *position });
                    }
                    if elements.len() >= URLGlob::MAX_SET {
                        return Err(GlobError { message: "range overflow", position: 0 });
                    }
                    elements.push(String::from_utf8_lossy(&current).into_owned());
                    current.clear();
                    *position += 1;
                    if byte == b'}' {
                        return Ok(GlobPart::Set { elements, name });
                    }
                }
                b'\\' if *position + 1 < bytes.len() => {
                    current.push(bytes[*position + 1]);
                    *position += 2;
                }
                other => {
                    current.push(other);
                    *position += 1;
                }
            }
        }
    }

    /// Reads a range after its `[`.
    fn range(bytes: &[u8], position: &mut usize, name: Option<String>) -> Result<GlobPart, GlobError> {
        let rest = &bytes[*position..];
        let bad = |at: usize| GlobError { message: "bad range", position: at };
        if rest.first().is_some_and(u8::is_ascii_alphabetic) {
            if rest.len() < 4 || rest[1] != b'-' {
                return Err(bad(*position));
            }
            let (first, last) = (rest[0], rest[2]);
            let mut step = 1u8;
            let mut used = 4;
            match rest[3] {
                b']' => {}
                b':' => {
                    let digits = rest[4..].iter().take_while(|b| b.is_ascii_digit()).count();
                    if digits == 0 || rest.get(4 + digits) != Some(&b']') {
                        return Err(bad(*position));
                    }
                    let value: u32 = std::str::from_utf8(&rest[4..4 + digits]).ok().and_then(|text| text.parse().ok()).ok_or(bad(*position))?;
                    step = u8::try_from(value).map_err(|_| bad(*position))?;
                    used = 5 + digits;
                }
                _ => return Err(bad(*position)),
            }
            *position += used;
            if step == 0
                || (first == last && step != 1)
                || (first != last && (first > last || step > last - first || last - first > b'z' - b'a'))
                || !last.is_ascii_alphabetic()
            {
                return Err(bad(*position));
            }
            return Ok(GlobPart::Letters { first, last, step, name });
        }
        if rest.first().is_some_and(u8::is_ascii_digit) {
            let number = |slice: &[u8]| -> Option<(u64, usize)> {
                let digits = slice.iter().take_while(|b| b.is_ascii_digit()).count();
                if digits == 0 {
                    return None;
                }
                Some((std::str::from_utf8(&slice[..digits]).ok()?.parse().ok()?, digits))
            };
            let width = if rest[0] == b'0' { rest.iter().take_while(|b| b.is_ascii_digit()).count() } else { 0 };
            let (first, mut used) = number(rest).ok_or(bad(*position))?;
            if rest.get(used) != Some(&b'-') {
                return Err(bad(*position + used));
            }
            used += 1;
            while matches!(rest.get(used), Some(b' ' | b'\t')) {
                used += 1;
            }
            let (last, digits) = number(&rest[used..]).ok_or(bad(*position + used))?;
            used += digits;
            let step = match rest.get(used) {
                Some(b']') => {
                    used += 1;
                    1
                }
                Some(b':') => {
                    let (step, digits) = number(&rest[used + 1..]).ok_or(bad(*position + used))?;
                    used += 1 + digits;
                    if rest.get(used) != Some(&b']') {
                        return Err(bad(*position + used));
                    }
                    used += 1;
                    step
                }
                _ => return Err(bad(*position + used)),
            };
            *position += used;
            if step == 0 || (first == last && step != 1) || (first != last && (first > last || step > last - first)) {
                return Err(bad(*position));
            }
            if u64::MAX - step < last {
                return Err(GlobError { message: "range end/step overflow", position: *position });
            }
            return Ok(GlobPart::Numbers { first, last, step, width, name });
        }
        Err(GlobError { message: "bad range specification", position: *position })
    }

    /// How many URLs it makes.
    pub fn count(&self) -> u64 {
        self.parts.iter().fold(1u64, |total, part| total.saturating_mul(part.count()))
    }

    /// Whether it has any set or range.
    pub fn globbed(&self) -> bool {
        self.parts.iter().any(|part| !matches!(part, GlobPart::Fixed(_)))
    }

    /// Every combination, in curl's order (the last part changes fastest),
    /// as the index each part takes.
    pub fn combinations(&self) -> URLGlobIterator<'_> {
        URLGlobIterator { glob: self, indices: vec![0; self.parts.len()], done: self.parts.iter().any(|part| part.count() == 0) }
    }

    /// The part indices of combination number `number` (from 0, in the
    /// order [`URLGlob::combinations`] gives them), or `None` past the last,
    /// so a glob of any size is walked without holding its combinations.
    pub fn indices_at(&self, number: u64) -> Option<Vec<u64>> {
        if number >= self.count() {
            return None;
        }
        let mut rest = number;
        let mut indices = vec![0u64; self.parts.len()];
        for (index, part) in self.parts.iter().enumerate().rev() {
            let count = part.count();
            indices[index] = rest % count;
            rest /= count;
        }
        Some(indices)
    }

    /// The URL for one combination.
    pub fn url(&self, indices: &[u64]) -> String {
        self.parts.iter().zip(indices).map(|(part, index)| part.value(*index)).collect()
    }

    /// Replaces `#N` and `#<name>` in an output file name with the values
    /// of this combination (curl's `glob_match_url`).
    ///
    /// # Errors
    ///
    /// A `#<name>` naming no part.
    pub fn file_name(&self, template: &str, indices: &[u64]) -> Result<String, GlobError> {
        let globs: Vec<(usize, &GlobPart)> = self.parts.iter().enumerate().filter(|(_, part)| !matches!(part, GlobPart::Fixed(_))).collect();
        let bytes = template.as_bytes();
        let mut out = String::with_capacity(template.len());
        let mut position = 0;
        while position < bytes.len() {
            if bytes[position] == b'#' {
                let digits = bytes[position + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 && !globs.is_empty() {
                    let number: usize = template[position + 1..position + 1 + digits].parse().unwrap_or(0);
                    if number >= 1 && number <= globs.len() {
                        let (index, part) = globs[number - 1];
                        out.push_str(&part.value(indices[index]));
                        position += 1 + digits;
                        continue;
                    }
                } else if bytes.get(position + 1) == Some(&b'<')
                    && let Some(close) = bytes[position + 2..].iter().position(|b| *b == b'>')
                {
                    let name = &template[position + 2..position + 2 + close];
                    let found = globs.iter().find(|(_, part)| part.name() == Some(name));
                    match found {
                        Some((index, part)) => {
                            out.push_str(&part.value(indices[*index]));
                            position += close + 3;
                            continue;
                        }
                        None => return Err(GlobError { message: "no glob exists with this name", position }),
                    }
                }
            }
            let length = template[position..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&template[position..position + length]);
            position += length;
        }
        Ok(out)
    }
}

/// The combinations of a [`URLGlob`], as part indices.
pub struct URLGlobIterator<'a> {
    glob: &'a URLGlob,
    indices: Vec<u64>,
    done: bool,
}

impl Iterator for URLGlobIterator<'_> {
    type Item = Vec<u64>;

    fn next(&mut self) -> Option<Vec<u64>> {
        if self.done {
            return None;
        }
        let current = self.indices.clone();
        let mut carry = true;
        for (index, part) in self.glob.parts.iter().enumerate().rev() {
            if !carry {
                break;
            }
            self.indices[index] += 1;
            if self.indices[index] < part.count() {
                carry = false;
            } else {
                self.indices[index] = 0;
            }
        }
        if carry {
            self.done = true;
        }
        Some(current)
    }
}
