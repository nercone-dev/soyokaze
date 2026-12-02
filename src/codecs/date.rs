//! Reading the dates HTTP fields carry.
//!
//! [`HTTPDate::parse`] reads an `HTTP-date` (RFC 9110 §5.6.7) as seconds since
//! the Unix epoch. Writing one is [`DateCache`]'s job, since a server writes a
//! date on every response and caches it per second.
//!
//! [`DateCache`]: crate::finalizer::DateCache

/// The `HTTP-date` grammar of RFC 9110 §5.6.7.
pub struct HTTPDate;

impl HTTPDate {
    /// Month names as an `HTTP-date` spells them, indexed from January.
    pub const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    /// Weekday names as `IMF-fixdate` and `asctime-date` spell them, indexed from Sunday.
    pub const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    /// Weekday names as `rfc850-date` spells them, indexed from Sunday.
    pub const LONG_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

    /// Reads an `HTTP-date` as seconds since the Unix epoch.
    ///
    /// All three formats RFC 9110 §5.6.7 says a recipient MUST accept are
    /// read: `IMF-fixdate` (`Sun, 06 Nov 1994 08:49:37 GMT`), the obsolete
    /// `rfc850-date` (`Sunday, 06-Nov-94 08:49:37 GMT`) and `asctime-date`
    /// (`Sun Nov  6 08:49:37 1994`). A two-digit `rfc850-date` year that would
    /// put the date more than 50 years in the future is read as the most
    /// recent past year with those digits, as the section requires; `now` is
    /// the current time that is judged against.
    ///
    /// `None` for anything else, a date that does not exist, a leap second,
    /// and a date before the epoch. The weekday is checked for its spelling
    /// only, since a sender that got it wrong still named the same instant.
    pub fn parse(text: &str, now: u64) -> Option<u64> {
        Self::fixdate(text).or_else(|| Self::rfc850(text, now)).or_else(|| Self::asctime(text))
    }

    /// `day-name "," SP date1 SP time-of-day SP GMT`, `date1` being
    /// `day SP month SP year`.
    pub fn fixdate(text: &str) -> Option<u64> {
        let (day_name, rest) = text.split_once(", ")?;
        Self::DAYS.contains(&day_name).then_some(())?;

        let mut parts = rest.split(' ');
        let day = Self::digits(parts.next()?, 2)?;
        let month = Self::month(parts.next()?)?;
        let year = Self::digits(parts.next()?, 4)?;
        let clock = Self::time(parts.next()?)?;
        (parts.next()? == "GMT" && parts.next().is_none()).then_some(())?;

        Self::seconds(year, month, day, clock)
    }

    /// `day-name-l "," SP date2 SP time-of-day SP GMT`, `date2` being
    /// `day "-" month "-" 2DIGIT`.
    pub fn rfc850(text: &str, now: u64) -> Option<u64> {
        let (day_name, rest) = text.split_once(", ")?;
        Self::LONG_DAYS.contains(&day_name).then_some(())?;

        let mut parts = rest.split(' ');
        let mut date = parts.next()?.split('-');
        let day = Self::digits(date.next()?, 2)?;
        let month = Self::month(date.next()?)?;
        let short = Self::digits(date.next()?, 2)?;
        date.next().is_none().then_some(())?;
        let clock = Self::time(parts.next()?)?;
        (parts.next()? == "GMT" && parts.next().is_none()).then_some(())?;

        // RFC 9110 §5.6.7: a year more than 50 years in the future is the
        // most recent past year with the same last two digits.
        let current = Self::year_of(now);
        let mut year = current - current % 100 + short;
        if year > current + 50 {
            year -= 100;
        }

        Self::seconds(year, month, day, clock)
    }

    /// `day-name SP date3 SP time-of-day SP year`, `date3` being
    /// `month SP ( 2DIGIT / ( SP 1DIGIT ))`.
    pub fn asctime(text: &str) -> Option<u64> {
        let rest = text.get(4..)?;
        Self::DAYS.contains(&text.get(..3)?).then_some(())?;
        (text.as_bytes().get(3) == Some(&b' ')).then_some(())?;

        let month = Self::month(rest.get(..3)?)?;
        (rest.as_bytes().get(3) == Some(&b' ')).then_some(())?;

        let day_field = rest.get(4..6)?;
        let day = match day_field.as_bytes() {
            [b' ', digit] if digit.is_ascii_digit() => u64::from(digit - b'0'),
            _ => Self::digits(day_field, 2)?,
        };

        let mut parts = rest.get(6..)?.strip_prefix(' ')?.split(' ');
        let clock = Self::time(parts.next()?)?;
        let year = Self::digits(parts.next()?, 4)?;
        parts.next().is_none().then_some(())?;

        Self::seconds(year, month, day, clock)
    }

    /// Exactly `count` ASCII digits, as a number.
    pub fn digits(text: &str, count: usize) -> Option<u64> {
        (text.len() == count && text.bytes().all(|octet| octet.is_ascii_digit())).then(|| text.bytes().fold(0, |sum, octet| sum * 10 + u64::from(octet - b'0')))
    }

    /// A month name, one-based, matched case-sensitively as the grammar
    /// spells it.
    pub fn month(text: &str) -> Option<u64> {
        Self::MONTHS.iter().position(|name| *name == text).map(|index| index as u64 + 1)
    }

    /// `hour ":" minute ":" second`, two digits each, in range.
    pub fn time(text: &str) -> Option<(u64, u64, u64)> {
        let mut parts = text.split(':');
        let hour = Self::digits(parts.next()?, 2)?;
        let minute = Self::digits(parts.next()?, 2)?;
        let second = Self::digits(parts.next()?, 2)?;
        parts.next().is_none().then_some(())?;

        (hour < 24 && minute < 60 && second < 60).then_some((hour, minute, second))
    }

    /// The seconds since the epoch for a civil date and time, or `None` for a
    /// date that does not exist or lies before the epoch.
    pub fn seconds(year: u64, month: u64, day: u64, (hour, minute, second): (u64, u64, u64)) -> Option<u64> {
        let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let length = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };

        if !(1..=12).contains(&month) || day < 1 || day > length || year < 1970 {
            return None;
        }

        // Howard Hinnant's days_from_civil.
        let (y, m, d) = (year as i64 - i64::from(month <= 2), month as i64, day as i64);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = u64::try_from(era * 146_097 + doe - 719_468).ok()?;

        Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
    }

    /// The civil year a count of seconds since the epoch falls in.
    pub fn year_of(seconds: u64) -> u64 {
        // Howard Hinnant's civil_from_days, for the year alone.
        let z = (seconds / 86_400) as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };

        (yoe + era * 400 + i64::from(month <= 2)) as u64
    }
}
