//! Dates: the calendar, and the `HTTP-date` that HTTP fields carry.
//!
//! [`Civil`] is the proleptic Gregorian calendar in UTC, converting a date and
//! time of day to and from seconds since the Unix epoch. Every date this crate
//! reads or writes goes through it: [`HTTPDate`] here, and the cookie-date of
//! [`SetCookie::date`], which is a looser grammar of its own.
//!
//! [`HTTPDate::parse`] reads an `HTTP-date` (RFC 9110 §5.6.7) and
//! [`HTTPDate::write`] writes one. [`DateCache`] keeps the date of the current
//! second written, since a server stamps one on every response.
//!
//! [`SetCookie::date`]: crate::cookies::SetCookie::date
//! [`DateCache`]: crate::finalizer::DateCache

/// A date and time of day in the proleptic Gregorian calendar, in UTC.
///
/// Month, day, hour, minute and second are as written: January is 1, the first
/// of the month is 1. Nothing stops a value naming a date that does not exist;
/// [`Civil::is_valid`] says whether it does, and [`Civil::to_unix`] refuses
/// one that does not. There are no leap seconds: second 60 is not valid, as
/// neither HTTP nor POSIX time counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Civil {
    /// The year, astronomically numbered: 1 BC is 0.
    pub year: i64,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day of the month, from 1.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 59.
    pub second: u8,
}

impl Civil {
    /// The seconds in a day, there being no leap seconds.
    pub const SECONDS_PER_DAY: i64 = 86_400;
    /// The days in one 400-year cycle, after which the calendar repeats.
    pub const DAYS_PER_ERA: i64 = 146_097;
    /// The days from 0000-03-01, where an era starts, to 1970-01-01.
    pub const EPOCH_OFFSET: i64 = 719_468;

    /// Whether `year` has a February 29: every fourth year, except centuries
    /// that are not a multiple of 400.
    pub fn is_leap_year(year: i64) -> bool {
        year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
    }

    /// The number of days in `month` of `year`, or `None` when `month` is not
    /// 1 to 12.
    pub fn days_in_month(year: i64, month: u8) -> Option<u8> {
        match month {
            2 if Self::is_leap_year(year) => Some(29),
            2 => Some(28),
            4 | 6 | 9 | 11 => Some(30),
            1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
            _ => None,
        }
    }

    /// The weekday of a count of days since the epoch, 0 being Sunday.
    pub fn weekday(days: i64) -> u8 {
        // 1970-01-01 was a Thursday, weekday 4.
        ((days.rem_euclid(7) + 4) % 7) as u8
    }

    /// Whether this names a date and time that exists.
    pub fn is_valid(&self) -> bool {
        Self::days_in_month(self.year, self.month).is_some_and(|length| (1..=length).contains(&self.day)) && self.hour < 24 && self.minute < 60 && self.second < 60
    }

    /// Midnight of the day `days` days after 1970-01-01, which is day 0.
    ///
    /// Every `i64` has an answer, so this never fails.
    pub fn from_days(days: i64) -> Self {
        // Howard Hinnant's civil_from_days, with eras counted from 0000-03-01
        // so that the leap day falls at the end of a year. The epoch offset is
        // added after splitting into eras so that no `i64` overflows.
        let era = days.div_euclid(Self::DAYS_PER_ERA);
        let shifted = days.rem_euclid(Self::DAYS_PER_ERA) + Self::EPOCH_OFFSET;
        let era = era + shifted / Self::DAYS_PER_ERA;
        let doe = shifted % Self::DAYS_PER_ERA;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };

        Self {
            year: era * 400 + yoe + i64::from(month <= 2),
            month: month as u8,
            day: day as u8,
            hour: 0,
            minute: 0,
            second: 0,
        }
    }

    /// The days from 1970-01-01 to this date, ignoring the time of day.
    ///
    /// `None` when the date does not exist or is too far away for an `i64`.
    pub fn to_days(&self) -> Option<i64> {
        if !Self::days_in_month(self.year, self.month).is_some_and(|length| (1..=length).contains(&self.day)) {
            return None;
        }

        // Howard Hinnant's days_from_civil.
        let (month, day) = (i64::from(self.month), i64::from(self.day));
        let year = self.year.checked_sub(i64::from(month <= 2))?;
        let era = year.div_euclid(400);
        let yoe = year.rem_euclid(400);
        let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;

        // Worked in `i128`, where nothing here can overflow, so that every
        // date `from_days` gives back maps to its day again; only the answer
        // has to fit an `i64`.
        let days = i128::from(era) * i128::from(Self::DAYS_PER_ERA) + i128::from(doe - Self::EPOCH_OFFSET);
        i64::try_from(days).ok()
    }

    /// The date and time `seconds` seconds after the Unix epoch.
    ///
    /// Every `i64` has an answer, so this never fails.
    pub fn from_unix(seconds: i64) -> Self {
        let days = seconds.div_euclid(Self::SECONDS_PER_DAY);
        let time = seconds.rem_euclid(Self::SECONDS_PER_DAY);

        Self {
            hour: (time / 3_600) as u8,
            minute: (time % 3_600 / 60) as u8,
            second: (time % 60) as u8,
            ..Self::from_days(days)
        }
    }

    /// The seconds from the Unix epoch to this date and time, negative before
    /// it.
    ///
    /// `None` when the date or time does not exist, or is too far away for an
    /// `i64`.
    pub fn to_unix(&self) -> Option<i64> {
        if !self.is_valid() {
            return None;
        }

        let time = i64::from(self.hour) * 3_600 + i64::from(self.minute) * 60 + i64::from(self.second);
        // As in `to_days`: `i128` for the working, `i64` for the answer.
        let seconds = i128::from(self.to_days()?) * i128::from(Self::SECONDS_PER_DAY) + i128::from(time);
        i64::try_from(seconds).ok()
    }
}

/// The `HTTP-date` grammar of RFC 9110 §5.6.7.
pub struct HTTPDate;

impl HTTPDate {
    /// Month names as an `HTTP-date` spells them, indexed from January.
    pub const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    /// Weekday names as `IMF-fixdate` and `asctime-date` spell them, indexed from Sunday.
    pub const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    /// Weekday names as `rfc850-date` spells them, indexed from Sunday.
    pub const LONG_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    /// The length of an `IMF-fixdate`, which is fixed: `Sun, 06 Nov 1994 08:49:37 GMT`.
    pub const LENGTH: usize = 29;
    /// The last second an `IMF-fixdate` can name, 9999-12-31 23:59:59, its
    /// year being four digits.
    pub const MAX: u64 = 253_402_300_799;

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
    /// A leap second, `23:59:60`, is within the grammar (§5.6.7 gives
    /// `time-of-day` the range `00:00:00` to `23:59:60`) and is read as
    /// `23:59:59`, since seconds since the epoch do not count leap seconds;
    /// [`HTTPDate::write`] never writes one.
    ///
    /// `None` for anything else, a date that does not exist, and a date
    /// before the epoch. The weekday is checked for its spelling only, since
    /// a sender that got it wrong still named the same instant.
    pub fn parse(text: &str, now: u64) -> Option<u64> {
        let civil = Self::fixdate(text).or_else(|| Self::rfc850(text, now)).or_else(|| Self::asctime(text))?;
        u64::try_from(civil.to_unix()?).ok()
    }

    /// Writes `unix_seconds` as an `IMF-fixdate` into `out`, the form RFC 9110
    /// §5.6.7 says a sender MUST generate.
    ///
    /// A time past [`HTTPDate::MAX`] is written as that, since a later year
    /// would not fit the four digits the grammar gives it.
    pub fn write(unix_seconds: u64, out: &mut [u8; Self::LENGTH]) {
        // MAX fits an i64, so the conversion cannot fail.
        let seconds = i64::try_from(unix_seconds.min(Self::MAX)).unwrap_or_default();
        let civil = Civil::from_unix(seconds);
        let year = civil.year as u64;

        out[..3].copy_from_slice(Self::DAYS[usize::from(Civil::weekday(seconds.div_euclid(Civil::SECONDS_PER_DAY)))].as_bytes());
        out[3..5].copy_from_slice(b", ");
        Self::write_digits(u64::from(civil.day), &mut out[5..7]);
        out[7] = b' ';
        out[8..11].copy_from_slice(Self::MONTHS[usize::from(civil.month - 1)].as_bytes());
        out[11] = b' ';
        Self::write_digits(year, &mut out[12..16]);
        out[16] = b' ';
        Self::write_digits(u64::from(civil.hour), &mut out[17..19]);
        out[19] = b':';
        Self::write_digits(u64::from(civil.minute), &mut out[20..22]);
        out[22] = b':';
        Self::write_digits(u64::from(civil.second), &mut out[23..25]);
        out[25..].copy_from_slice(b" GMT");
    }

    /// [`HTTPDate::write`], returning the date as a string.
    pub fn format(unix_seconds: u64) -> String {
        let mut out = [0u8; Self::LENGTH];
        Self::write(unix_seconds, &mut out);
        out.iter().map(|&octet| char::from(octet)).collect()
    }

    /// `day-name "," SP date1 SP time-of-day SP GMT`, `date1` being
    /// `day SP month SP year`.
    ///
    /// The date is read, not checked: [`Civil::to_unix`] refuses one that
    /// does not exist, such as 31 November.
    pub fn fixdate(text: &str) -> Option<Civil> {
        let (day_name, rest) = text.split_once(", ")?;
        Self::DAYS.contains(&day_name).then_some(())?;

        let mut parts = rest.split(' ');
        let day = Self::digits(parts.next()?, 2)?;
        let month = Self::month(parts.next()?)?;
        let year = Self::digits(parts.next()?, 4)?;
        let (hour, minute, second) = Self::time(parts.next()?)?;
        (parts.next()? == "GMT" && parts.next().is_none()).then_some(())?;

        Some(Civil { year: i64::from(year), month, day: u8::try_from(day).ok()?, hour, minute, second })
    }

    /// `day-name-l "," SP date2 SP time-of-day SP GMT`, `date2` being
    /// `day "-" month "-" 2DIGIT`.
    ///
    /// The century is chosen against `now`, seconds since the epoch. The date
    /// is read, not checked: [`Civil::to_unix`] refuses one that does not
    /// exist.
    pub fn rfc850(text: &str, now: u64) -> Option<Civil> {
        let (day_name, rest) = text.split_once(", ")?;
        Self::LONG_DAYS.contains(&day_name).then_some(())?;

        let mut parts = rest.split(' ');
        let mut date = parts.next()?.split('-');
        let day = Self::digits(date.next()?, 2)?;
        let month = Self::month(date.next()?)?;
        let short = i64::from(Self::digits(date.next()?, 2)?);
        date.next().is_none().then_some(())?;
        let (hour, minute, second) = Self::time(parts.next()?)?;
        (parts.next()? == "GMT" && parts.next().is_none()).then_some(())?;

        // RFC 9110 §5.6.7: a timestamp more than 50 years in the future is
        // in the most recent past year with the same last two digits.
        let current = Civil::from_unix(i64::try_from(now).unwrap_or(i64::MAX));
        let mut date = Civil { year: current.year - current.year % 100 + short, month, day: u8::try_from(day).ok()?, hour, minute, second };
        if date > (Civil { year: current.year + 50, ..current }) {
            date.year -= 100;
        }

        Some(date)
    }

    /// `day-name SP date3 SP time-of-day SP year`, `date3` being
    /// `month SP ( 2DIGIT / ( SP 1DIGIT ))`.
    ///
    /// The date is read, not checked: [`Civil::to_unix`] refuses one that
    /// does not exist, such as 31 November.
    pub fn asctime(text: &str) -> Option<Civil> {
        let rest = text.get(4..)?;
        Self::DAYS.contains(&text.get(..3)?).then_some(())?;
        (text.as_bytes().get(3) == Some(&b' ')).then_some(())?;

        let month = Self::month(rest.get(..3)?)?;
        (rest.as_bytes().get(3) == Some(&b' ')).then_some(())?;

        let day_field = rest.get(4..6)?;
        let day = match day_field.as_bytes() {
            [b' ', digit] if digit.is_ascii_digit() => u32::from(digit - b'0'),
            _ => Self::digits(day_field, 2)?,
        };

        let mut parts = rest.get(6..)?.strip_prefix(' ')?.split(' ');
        let (hour, minute, second) = Self::time(parts.next()?)?;
        let year = Self::digits(parts.next()?, 4)?;
        parts.next().is_none().then_some(())?;

        Some(Civil { year: i64::from(year), month, day: u8::try_from(day).ok()?, hour, minute, second })
    }

    /// Exactly `count` ASCII digits, as a number. `count` is at most 4, so
    /// the number fits.
    pub fn digits(text: &str, count: usize) -> Option<u32> {
        (count <= 4 && text.len() == count && text.bytes().all(|octet| octet.is_ascii_digit())).then(|| text.bytes().fold(0, |sum, octet| sum * 10 + u32::from(octet - b'0')))
    }

    /// Writes the last `out.len()` decimal digits of `value` into `out`,
    /// padded with zeros.
    pub fn write_digits(mut value: u64, out: &mut [u8]) {
        for octet in out.iter_mut().rev() {
            *octet = b'0' + (value % 10) as u8;
            value /= 10;
        }
    }

    /// A month name, one-based, matched case-sensitively as the grammar
    /// spells it.
    pub fn month(text: &str) -> Option<u8> {
        Self::MONTHS.iter().position(|name| *name == text).map(|index| index as u8 + 1)
    }

    /// `hour ":" minute ":" second`, two digits each, in the range
    /// `00:00:00` to `23:59:60` that RFC 9110 §5.6.7 gives `time-of-day`.
    ///
    /// The leap second `23:59:60` is returned as `23:59:59`: a [`Civil`]
    /// has no second 60, and the instant it names is the last second of
    /// the day as seconds since the epoch count it.
    pub fn time(text: &str) -> Option<(u8, u8, u8)> {
        let mut parts = text.split(':');
        let hour = Self::digits(parts.next()?, 2)?;
        let minute = Self::digits(parts.next()?, 2)?;
        let second = Self::digits(parts.next()?, 2)?;
        parts.next().is_none().then_some(())?;

        let second = match (hour, minute, second) {
            (23, 59, 60) => 59,
            _ => second,
        };

        (hour < 24 && minute < 60 && second < 60).then_some((hour as u8, minute as u8, second as u8))
    }

    /// The civil year a count of seconds since the epoch falls in.
    pub fn year_of(seconds: u64) -> u64 {
        Civil::from_unix(i64::try_from(seconds).unwrap_or(i64::MAX)).year as u64
    }
}
