//! Structured Field Values for HTTP (RFC 9651).
//!
//! The syntax newer HTTP fields are written in: `Priority` (RFC 9218) is a
//! Dictionary, `Capsule-Protocol` (RFC 9297) an Item. [`List::parse`],
//! [`Dictionary::parse`] and [`Item::parse`] follow the parsing algorithms of
//! RFC 9651 §4.2 step by step, failing wherever they fail, and the
//! `Display` implementations follow the serialisation algorithms of §4.1, so
//! a value parsed and written back is the canonical form of what came in.
//!
//! Nothing here knows any particular field: what `u=` means in `Priority`
//! is [`crate::priority`]'s business. Decimals are held as an exact count of
//! thousandths rather than a float, since RFC 9651 §3.3.2 gives them three
//! fractional digits and no more.

use std::collections::HashMap;
use std::fmt;

use crate::codecs::base64::Base64;
use crate::errors::Error;

/// One bare value: what an Item, a parameter or an Inner List member holds
/// before its parameters (RFC 9651 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BareItem {
    /// An Integer, at most fifteen digits (§3.3.1).
    Integer(i64),
    /// A Decimal, as a count of thousandths: `1.5` is `Decimal(1500)`
    /// (§3.3.2).
    Decimal(i64),
    /// A String of printable ASCII (§3.3.3).
    String(String),
    /// A Token (§3.3.4).
    Token(String),
    /// A Byte Sequence (§3.3.5).
    ByteSequence(Vec<u8>),
    /// A Boolean (§3.3.6).
    Boolean(bool),
    /// A Date, in seconds since the Unix epoch (§3.3.7).
    Date(i64),
    /// A Display String: Unicode text (§3.3.8).
    DisplayString(String),
}

/// The parameters of an Item or an Inner List, in order, each key once
/// (RFC 9651 §3.1.2). A key that appears twice keeps its first place and
/// its last value, as the parsing algorithm does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters(pub Vec<(String, BareItem)>);

/// An Item: a bare value with parameters (RFC 9651 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The value.
    pub bare: BareItem,
    /// Its parameters.
    pub parameters: Parameters,
}

/// An Inner List: Items within parentheses, with parameters of its own
/// (RFC 9651 §3.1.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InnerList {
    /// The members.
    pub items: Vec<Item>,
    /// The list's own parameters.
    pub parameters: Parameters,
}

/// A member of a List or a value in a Dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// A single Item.
    Item(Item),
    /// An Inner List.
    InnerList(InnerList),
}

/// A List: members separated by commas (RFC 9651 §3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct List(pub Vec<Member>);

/// A Dictionary: keys with members, in order, each key once (RFC 9651 §3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dictionary(pub Vec<(String, Member)>);

impl Parameters {
    /// The value of `key`, if it is present.
    pub fn get(&self, key: &str) -> Option<&BareItem> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    /// Sets `key`, in place when it is already present.
    pub fn set(&mut self, key: impl Into<String>, value: BareItem) {
        let key = key.into();
        match self.0.iter_mut().find(|(name, _)| *name == key) {
            Some((_, held)) => *held = value,
            None => self.0.push((key, value)),
        }
    }

    /// Parses parameters off the front of `input` (RFC 9651 §4.2.3.2).
    fn parse(input: &mut Input) -> Result<Self, Error> {
        let mut parameters = Self::default();
        let mut keys = Keys::default();

        while input.peek() == Some(b';') {
            input.next();
            input.skip_sp();
            let key = Input::key(input)?;
            let value = match input.peek() {
                Some(b'=') => {
                    input.next();
                    BareItem::parse_from(input)?
                }
                _ => BareItem::Boolean(true),
            };
            keys.set(&mut parameters.0, key, value);
        }

        Ok(parameters)
    }
}

impl Item {
    /// An Item without parameters.
    pub fn new(bare: BareItem) -> Self {
        Self { bare, parameters: Parameters::default() }
    }

    /// Parses a whole field value as an Item (RFC 9651 §4.2, §4.2.3).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for anything the algorithm fails on.
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        Input::whole(input, Self::parse_from)
    }

    fn parse_from(input: &mut Input) -> Result<Self, Error> {
        let bare = BareItem::parse_from(input)?;
        let parameters = Parameters::parse(input)?;
        Ok(Self { bare, parameters })
    }
}

impl InnerList {
    /// Parses an Inner List off the front of `input` (RFC 9651 §4.2.1.2).
    fn parse_from(input: &mut Input) -> Result<Self, Error> {
        if input.next() != Some(b'(') {
            return Err(Input::fail("an inner list does not open with a parenthesis"));
        }

        let mut items = Vec::new();

        loop {
            input.skip_sp();

            match input.peek() {
                None => return Err(Input::fail("an inner list is not closed")),
                Some(b')') => {
                    input.next();
                    let parameters = Parameters::parse(input)?;
                    return Ok(Self { items, parameters });
                }
                Some(_) => {
                    items.push(Item::parse_from(input)?);
                    if !matches!(input.peek(), Some(b' ' | b')')) {
                        return Err(Input::fail("inner list members are not separated by spaces"));
                    }
                }
            }
        }
    }
}

impl Member {
    /// Parses an Item or an Inner List off the front of `input` (RFC 9651
    /// §4.2.1.1).
    fn parse_from(input: &mut Input) -> Result<Self, Error> {
        match input.peek() {
            Some(b'(') => InnerList::parse_from(input).map(Self::InnerList),
            _ => Item::parse_from(input).map(Self::Item),
        }
    }
}

impl List {
    /// Parses a whole field value as a List (RFC 9651 §4.2, §4.2.1).
    ///
    /// An empty value is an empty List.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for anything the algorithm fails on.
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        Input::whole(input, |input| {
            let mut members = Vec::new();

            while !input.is_empty() {
                members.push(Member::parse_from(input)?);
                if !Input::separator(input)? {
                    break;
                }
            }

            Ok(Self(members))
        })
    }
}

impl Dictionary {
    /// Parses a whole field value as a Dictionary (RFC 9651 §4.2, §4.2.2).
    ///
    /// An empty value is an empty Dictionary. A key that appears twice keeps
    /// its first place and its last value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for anything the algorithm fails on.
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        Input::whole(input, |input| {
            let mut dictionary = Self::default();
            let mut keys = Keys::default();

            while !input.is_empty() {
                let key = Input::key(input)?;
                let member = match input.peek() {
                    Some(b'=') => {
                        input.next();
                        Member::parse_from(input)?
                    }
                    _ => {
                        let parameters = Parameters::parse(input)?;
                        Member::Item(Item { bare: BareItem::Boolean(true), parameters })
                    }
                };
                keys.set(&mut dictionary.0, key, member);

                if !Input::separator(input)? {
                    break;
                }
            }

            Ok(dictionary)
        })
    }

    /// The member under `key`, if it is present.
    pub fn get(&self, key: &str) -> Option<&Member> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, member)| member)
    }

    /// Sets `key`, in place when it is already present.
    pub fn set(&mut self, key: impl Into<String>, member: Member) {
        let key = key.into();
        match self.0.iter_mut().find(|(name, _)| *name == key) {
            Some((_, held)) => *held = member,
            None => self.0.push((key, member)),
        }
    }
}

impl BareItem {
    /// The largest magnitude an Integer may have (RFC 9651 §3.3.1).
    pub const MAX_INTEGER: i64 = 999_999_999_999_999;
    /// The largest magnitude a Decimal may have, in thousandths (RFC 9651
    /// §3.3.2: twelve integer digits and three fractional ones).
    pub const MAX_DECIMAL: i64 = 999_999_999_999_999;

    /// Parses a bare value off the front of `input` (RFC 9651 §4.2.3.1).
    fn parse_from(input: &mut Input) -> Result<Self, Error> {
        match input.peek() {
            Some(b'-' | b'0'..=b'9') => Self::number(input),
            Some(b'"') => Self::string(input),
            Some(b'*' | b'A'..=b'Z' | b'a'..=b'z') => Self::token(input),
            Some(b':') => Self::bytes(input),
            Some(b'?') => Self::boolean(input),
            Some(b'@') => Self::date(input),
            Some(b'%') => Self::display(input),
            _ => Err(Input::fail("no bare item starts here")),
        }
    }

    /// RFC 9651 §4.2.4.
    fn number(input: &mut Input) -> Result<Self, Error> {
        let negative = input.peek() == Some(b'-');
        if negative {
            input.next();
        }

        if !input.peek().is_some_and(|octet| octet.is_ascii_digit()) {
            return Err(Input::fail("a number has no digits"));
        }

        let mut digits: u32 = 0;
        let mut value: i64 = 0;
        let mut point: Option<u32> = None;

        while let Some(octet) = input.peek() {
            match octet {
                b'0'..=b'9' => {
                    value = value * 10 + i64::from(octet - b'0');
                    digits += 1;
                }
                b'.' if point.is_none() => {
                    if digits > 12 {
                        return Err(Input::fail("a decimal has more than twelve integer digits"));
                    }
                    point = Some(digits);
                    digits += 1;
                }
                _ => break,
            }
            input.next();

            match point {
                None if digits > 15 => return Err(Input::fail("an integer has more than fifteen digits")),
                Some(_) if digits > 16 => return Err(Input::fail("a decimal has more than sixteen characters")),
                _ => {}
            }
        }

        let sign = if negative { -1 } else { 1 };

        let Some(point) = point else {
            return Ok(Self::Integer(sign * value));
        };

        let fraction = digits - point - 1;
        if fraction == 0 {
            return Err(Input::fail("a decimal ends in its point"));
        }
        if fraction > 3 {
            return Err(Input::fail("a decimal has more than three fractional digits"));
        }

        Ok(Self::Decimal(sign * value * 10i64.pow(3 - fraction)))
    }

    /// RFC 9651 §4.2.5.
    fn string(input: &mut Input) -> Result<Self, Error> {
        input.next();
        let mut out = String::new();

        loop {
            match input.next() {
                None => return Err(Input::fail("a string is not closed")),
                Some(b'\\') => match input.next() {
                    Some(escaped @ (b'"' | b'\\')) => out.push(char::from(escaped)),
                    _ => return Err(Input::fail("a string escapes something other than a quote or a backslash")),
                },
                Some(b'"') => return Ok(Self::String(out)),
                Some(octet @ 0x20..=0x7e) => out.push(char::from(octet)),
                Some(_) => return Err(Input::fail("a string holds an octet that is not printable ASCII")),
            }
        }
    }

    /// RFC 9651 §4.2.6.
    fn token(input: &mut Input) -> Result<Self, Error> {
        let mut out = String::new();

        while let Some(octet) = input.peek() {
            if !(Self::tchar(octet) || octet == b':' || octet == b'/') {
                break;
            }
            out.push(char::from(octet));
            input.next();
        }

        Ok(Self::Token(out))
    }

    /// RFC 9651 §4.2.7. Padding is not required, but nothing but padding
    /// may follow it, and the bits it would displace are not checked, as
    /// the section recommends. Content that base64 cannot decode fails, as
    /// the section requires: a last group of one symbol, which carries less
    /// than an octet, and padding of any length but the one that completes
    /// the last group (RFC 4648 §4).
    fn bytes(input: &mut Input) -> Result<Self, Error> {
        input.next();
        let mut sextets = Vec::new();
        let mut padding = 0usize;

        loop {
            match input.next() {
                None => return Err(Input::fail("a byte sequence is not closed")),
                Some(b':') => break,
                Some(b'=') => padding += 1,
                Some(_) if padding > 0 => return Err(Input::fail("a byte sequence goes on after its padding")),
                Some(symbol) => match Base64::value(symbol) {
                    Some(value) => sextets.push(value),
                    None => return Err(Input::fail("a byte sequence holds a symbol outside base64")),
                },
            }
        }

        if sextets.len() % 4 == 1 {
            return Err(Input::fail("a byte sequence ends in a symbol that carries no whole octet"));
        }

        if padding > 0 && padding != (4 - sextets.len() % 4) % 4 {
            return Err(Input::fail("a byte sequence is padded to the wrong length"));
        }

        let mut out = Vec::with_capacity(sextets.len() * 3 / 4);
        for group in sextets.chunks(4) {
            let packed = group.iter().fold(0u32, |packed, value| packed << 6 | u32::from(*value)) << (6 * (4 - group.len()));
            let octets = [(packed >> 16) as u8, (packed >> 8) as u8, packed as u8];
            // Two symbols carry one octet and three carry two.
            let whole = (group.len() * 6) / 8;
            out.extend_from_slice(&octets[..whole]);
        }

        Ok(Self::ByteSequence(out))
    }

    /// RFC 9651 §4.2.8.
    fn boolean(input: &mut Input) -> Result<Self, Error> {
        input.next();
        match input.next() {
            Some(b'1') => Ok(Self::Boolean(true)),
            Some(b'0') => Ok(Self::Boolean(false)),
            _ => Err(Input::fail("a boolean is neither ?0 nor ?1")),
        }
    }

    /// RFC 9651 §4.2.9.
    fn date(input: &mut Input) -> Result<Self, Error> {
        input.next();
        match Self::number(input)? {
            Self::Integer(seconds) => Ok(Self::Date(seconds)),
            _ => Err(Input::fail("a date is not an integer")),
        }
    }

    /// RFC 9651 §4.2.10.
    fn display(input: &mut Input) -> Result<Self, Error> {
        input.next();
        if input.next() != Some(b'"') {
            return Err(Input::fail("a display string does not open with a quote"));
        }

        let mut octets = Vec::new();

        loop {
            match input.next() {
                None => return Err(Input::fail("a display string is not closed")),
                Some(b'%') => {
                    let high = input.next().and_then(Self::lowercase_hex);
                    let low = input.next().and_then(Self::lowercase_hex);
                    match (high, low) {
                        (Some(high), Some(low)) => octets.push(high << 4 | low),
                        _ => return Err(Input::fail("a display string escape is not two lowercase hexadecimal digits")),
                    }
                }
                Some(b'"') => {
                    return String::from_utf8(octets).map(Self::DisplayString).map_err(|_| Input::fail("a display string is not UTF-8"));
                }
                Some(octet @ 0x20..=0x7e) => octets.push(octet),
                Some(_) => return Err(Input::fail("a display string holds an octet that is not printable ASCII")),
            }
        }
    }

    fn lowercase_hex(octet: u8) -> Option<u8> {
        match octet {
            b'0'..=b'9' => Some(octet - b'0'),
            b'a'..=b'f' => Some(octet - b'a' + 10),
            _ => None,
        }
    }

    /// Whether `octet` is a `tchar` (RFC 9110 §5.6.2).
    pub fn tchar(octet: u8) -> bool {
        octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&octet)
    }

    /// Checks that the value can be serialised (RFC 9651 §4.1.3 to §4.1.11):
    /// a number in range, a string of printable ASCII, a well-formed token.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] naming what cannot be written.
    pub fn check(&self) -> Result<(), Error> {
        let refuse = |reason: &str| Err(Error::Invalid(format!("a structured field value cannot hold {reason}")));

        match self {
            Self::Integer(value) | Self::Date(value) if value.unsigned_abs() > Self::MAX_INTEGER as u64 => refuse("an integer of more than fifteen digits"),
            Self::Decimal(value) if value.unsigned_abs() > Self::MAX_DECIMAL as u64 => refuse("a decimal of more than twelve integer digits"),
            Self::String(text) if !text.bytes().all(|octet| (0x20..=0x7e).contains(&octet)) => refuse("a string that is not printable ASCII"),
            Self::Token(token) => {
                let mut octets = token.bytes();
                let first = octets.next().is_some_and(|octet| octet.is_ascii_alphabetic() || octet == b'*');
                if first && octets.all(|octet| Self::tchar(octet) || octet == b':' || octet == b'/') { Ok(()) } else { refuse("a malformed token") }
            }
            _ => Ok(()),
        }
    }
}

impl fmt::Display for BareItem {
    /// RFC 9651 §4.1.3. Values [`BareItem::check`] refuses are written as
    /// they are, which would not parse back; check first where that matters.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(value) => write!(f, "{value}"),
            Self::Decimal(thousandths) => {
                let sign = if *thousandths < 0 { "-" } else { "" };
                let magnitude = thousandths.unsigned_abs();
                let mut fraction = format!("{:03}", magnitude % 1000);
                while fraction.len() > 1 && fraction.ends_with('0') {
                    fraction.pop();
                }
                write!(f, "{sign}{}.{fraction}", magnitude / 1000)
            }
            Self::String(text) => {
                f.write_str("\"")?;
                for character in text.chars() {
                    if matches!(character, '"' | '\\') {
                        f.write_str("\\")?;
                    }
                    write!(f, "{character}")?;
                }
                f.write_str("\"")
            }
            Self::Token(token) => f.write_str(token),
            Self::ByteSequence(octets) => write!(f, ":{}:", Base64::encode(octets)),
            Self::Boolean(value) => f.write_str(if *value { "?1" } else { "?0" }),
            Self::Date(seconds) => write!(f, "@{seconds}"),
            Self::DisplayString(text) => {
                f.write_str("%\"")?;
                for octet in text.bytes() {
                    match octet {
                        b'%' | b'"' | 0x00..=0x1f | 0x7f..=0xff => write!(f, "%{octet:02x}")?,
                        _ => write!(f, "{}", char::from(octet))?,
                    }
                }
                f.write_str("\"")
            }
        }
    }
}

impl fmt::Display for Parameters {
    /// RFC 9651 §4.1.1.2: a parameter that is Boolean true is written as its
    /// key alone.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (key, value) in &self.0 {
            write!(f, ";{key}")?;
            if *value != BareItem::Boolean(true) {
                write!(f, "={value}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.bare, self.parameters)
    }
}

impl fmt::Display for InnerList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        for (index, item) in self.items.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{item}")?;
        }
        write!(f, "){}", self.parameters)
    }
}

impl fmt::Display for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Item(item) => write!(f, "{item}"),
            Self::InnerList(list) => write!(f, "{list}"),
        }
    }
}

impl fmt::Display for List {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, member) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{member}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Dictionary {
    /// RFC 9651 §4.1.2: a member that is an Item of Boolean true is written
    /// as its key and parameters alone.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (key, member)) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            f.write_str(key)?;
            match member {
                Member::Item(Item { bare: BareItem::Boolean(true), parameters }) => write!(f, "{parameters}")?,
                member => write!(f, "={member}")?,
            }
        }
        Ok(())
    }
}

/// Where each key of a Dictionary or of Parameters being parsed sits, so
/// that finding a repeated one does not mean a walk over every key before it:
/// the peer chooses how many there are.
///
/// A few keys, which is what real fields carry, are compared one by one
/// without allocating. The map hashes with a random seed, so the peer cannot
/// pick keys that collide in it.
#[derive(Default)]
struct Keys {
    places: HashMap<String, usize>,
}

impl Keys {
    /// The most keys that are compared one by one.
    const COMPARED: usize = 16;

    /// Puts `value` under `key` in `held`: in place of the one a repeated key
    /// had, and at the end otherwise (RFC 9651 §4.2.2, §4.2.3.2).
    fn set<T>(&mut self, held: &mut Vec<(String, T)>, key: String, value: T) {
        let place = match held.len() <= Self::COMPARED {
            true => held.iter().position(|(name, _)| *name == key),
            false => {
                if self.places.is_empty() {
                    self.places = held.iter().enumerate().map(|(place, (name, _))| (name.clone(), place)).collect();
                }
                self.places.get(&key).copied()
            }
        };

        if let Some(place) = place {
            held[place].1 = value;
            return;
        }

        if !self.places.is_empty() {
            self.places.insert(key.clone(), held.len());
        }
        held.push((key, value));
    }
}

/// The octets being parsed and how far parsing has got.
struct Input<'a> {
    octets: &'a [u8],
    at: usize,
}

impl<'a> Input<'a> {
    /// Runs one top-level parse over a whole field value (RFC 9651 §4.2):
    /// leading and trailing spaces are dropped and anything left over fails.
    fn whole<T>(octets: &'a [u8], parse: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        if !octets.is_ascii() {
            return Err(Self::fail("the value is not ASCII"));
        }

        let mut input = Self { octets, at: 0 };
        input.skip_sp();
        let parsed = parse(&mut input)?;
        input.skip_sp();

        if !input.is_empty() {
            return Err(Self::fail("something follows the value"));
        }

        Ok(parsed)
    }

    fn fail(reason: &str) -> Error {
        Error::Protocol(format!("structured field value: {reason}"))
    }

    fn peek(&self) -> Option<u8> {
        self.octets.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let octet = self.peek()?;
        self.at += 1;
        Some(octet)
    }

    fn is_empty(&self) -> bool {
        self.at >= self.octets.len()
    }

    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    /// What follows a List or Dictionary member: optional whitespace, then
    /// the end (`false`) or a comma and the next member (`true`).
    fn separator(input: &mut Self) -> Result<bool, Error> {
        input.skip_ows();
        if input.is_empty() {
            return Ok(false);
        }
        if input.next() != Some(b',') {
            return Err(Self::fail("members are not separated by commas"));
        }
        input.skip_ows();
        if input.is_empty() {
            return Err(Self::fail("a trailing comma"));
        }
        Ok(true)
    }

    /// RFC 9651 §4.2.3.3.
    fn key(input: &mut Self) -> Result<String, Error> {
        if !input.peek().is_some_and(|octet| octet.is_ascii_lowercase() || octet == b'*') {
            return Err(Self::fail("a key does not start with a lowercase letter or *"));
        }

        let mut key = String::new();
        while let Some(octet) = input.peek() {
            if !(octet.is_ascii_lowercase() || octet.is_ascii_digit() || matches!(octet, b'_' | b'-' | b'.' | b'*')) {
                break;
            }
            key.push(char::from(octet));
            input.next();
        }
        Ok(key)
    }
}
