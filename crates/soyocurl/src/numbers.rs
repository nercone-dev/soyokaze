//! The number formats curl's options take (`src/tool_paramhlp.c`).

use crate::parameters::ParameterError;

/// Parsers for numeric option arguments.
pub struct Numbers;

impl Numbers {
    /// A whole number, which may be negative (`str2num`).
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadNumeric`] for anything else,
    /// [`ParameterError::NumberTooLarge`] past `i64`.
    pub fn integer(text: &str) -> Result<i64, ParameterError> {
        let digits = text.strip_prefix('-').unwrap_or(text);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParameterError::BadNumeric);
        }
        text.parse::<i64>().map_err(|_| ParameterError::NumberTooLarge)
    }

    /// A non-negative whole number (`str2unum`).
    ///
    /// # Errors
    ///
    /// As [`Numbers::integer`], and [`ParameterError::NegativeNumeric`] for
    /// a negative one.
    pub fn unsigned(text: &str) -> Result<u64, ParameterError> {
        let value = Numbers::integer(text)?;
        u64::try_from(value).map_err(|_| ParameterError::NegativeNumeric)
    }

    /// A non-negative whole number no larger than `max` (`str2unummax`).
    ///
    /// # Errors
    ///
    /// As [`Numbers::unsigned`], and [`ParameterError::NumberTooLarge`]
    /// past `max`.
    pub fn bounded<T: TryFrom<u64>>(text: &str, max: u64) -> Result<T, ParameterError> {
        let value = Numbers::unsigned(text)?;
        if value > max {
            return Err(ParameterError::NumberTooLarge);
        }
        T::try_from(value).map_err(|_| ParameterError::NumberTooLarge)
    }

    /// Seconds with an optional fraction, as milliseconds (`secs2ms`);
    /// digits past the third decimal are dropped.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadNumeric`] for anything but digits, one point
    /// and more digits.
    pub fn milliseconds(text: &str) -> Result<u64, ParameterError> {
        let (whole, fraction) = match text.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (text, None),
        };
        if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParameterError::BadNumeric);
        }
        let seconds: u64 = whole.parse().map_err(|_| ParameterError::BadNumeric)?;
        if seconds >= (i64::MAX as u64) / 1000 - 1 {
            return Err(ParameterError::BadNumeric);
        }
        let mut milliseconds = 0u64;
        if let Some(fraction) = fraction {
            if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParameterError::BadNumeric);
            }
            let mut place = 100u64;
            for digit in fraction.bytes() {
                milliseconds += u64::from(digit - b'0') * place;
                place /= 10;
            }
        }
        Ok(seconds * 1000 + milliseconds)
    }

    /// A size with an optional unit (`K`, `M`, `G`, `T`, `P`, binary
    /// multiples, any case; `B` for bytes) and, with a unit, a fraction
    /// (`GetSizeParameter`).
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadNumeric`] for a malformed number,
    /// [`ParameterError::BadUse`] for an unknown unit or a fraction of a
    /// byte, [`ParameterError::NumberTooLarge`] past `i64`.
    pub fn size(text: &str) -> Result<u64, ParameterError> {
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(ParameterError::BadNumeric);
        }
        let value: u64 = text[..digits].parse().map_err(|_| ParameterError::NumberTooLarge)?;
        let mut rest = &text[digits..];
        let mut fraction = "";
        if let Some(after) = rest.strip_prefix('.') {
            let length = after.bytes().take_while(u8::is_ascii_digit).count();
            if length == 0 {
                return Err(ParameterError::BadNumeric);
            }
            fraction = &after[..length];
            rest = &after[length..];
        }
        if rest.len() > 1 {
            return Err(ParameterError::BadUse);
        }
        let multiplier: u64 = match rest.bytes().next().map(|b| b | 0x20) {
            None | Some(b'b') => {
                if !fraction.is_empty() {
                    return Err(ParameterError::BadUse);
                }
                1
            }
            Some(b'k') => 1 << 10,
            Some(b'm') => 1 << 20,
            Some(b'g') => 1 << 30,
            Some(b't') => 1 << 40,
            Some(b'p') => 1 << 50,
            Some(_) => return Err(ParameterError::BadUse),
        };
        let mut add = 0u64;
        for digit in fraction.bytes().rev() {
            add = (u64::from(digit - b'0') * multiplier + add) / 10;
        }
        let total = value.checked_mul(multiplier).and_then(|scaled| scaled.checked_add(add)).ok_or(ParameterError::NumberTooLarge)?;
        if total > i64::MAX as u64 {
            return Err(ParameterError::NumberTooLarge);
        }
        Ok(total)
    }

    /// An octal number no larger than `max` (`oct2nummax`).
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadNumeric`] for anything but octal digits,
    /// [`ParameterError::NumberTooLarge`] past `max`.
    pub fn octal(text: &str, max: u32) -> Result<u32, ParameterError> {
        if text.is_empty() || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return Err(ParameterError::BadNumeric);
        }
        let value = u32::from_str_radix(text, 8).map_err(|_| ParameterError::NumberTooLarge)?;
        if value > max {
            return Err(ParameterError::NumberTooLarge);
        }
        Ok(value)
    }
}
