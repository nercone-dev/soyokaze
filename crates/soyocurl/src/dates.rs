//! Reading the free-form dates `-z` takes (curl's `curl_getdate`,
//! `lib/parsedate.c`).
//!
//! Up to six parts, each a name (weekday, month, time zone), a time
//! (`HH:MM[:SS]`), a number (day, year, `YYYYMMDD`) or a `+HHMM`/`-HHMM`
//! offset, in any order, separated by anything else. This takes every date
//! HTTP sends (RFC 9110 §5.6.7) and the looser forms people type.

/// The date reader.
pub struct Dates;

/// What has been read of a date so far.
#[derive(Clone, Copy, Debug, Default)]
struct When {
    weekday: Option<u8>,
    month: Option<u8>,
    day: Option<u32>,
    seconds: Option<u32>,
    year: Option<i64>,
    offset: Option<i64>,
}

impl Dates {
    /// Time zone names and their offsets west of UTC, in minutes (curl's
    /// `tz` table, without the military letters other than `Z`).
    const ZONES: &'static [(&'static str, i64)] = &[
        ("GMT", 0),
        ("UT", 0),
        ("UTC", 0),
        ("WET", 0),
        ("BST", -60),
        ("WAT", 60),
        ("AST", 240),
        ("ADT", 180),
        ("EST", 300),
        ("EDT", 240),
        ("CST", 360),
        ("CDT", 300),
        ("MST", 420),
        ("MDT", 360),
        ("PST", 480),
        ("PDT", 420),
        ("YST", 540),
        ("YDT", 480),
        ("HST", 600),
        ("HDT", 540),
        ("CAT", 600),
        ("AHST", 600),
        ("NT", 660),
        ("IDLW", 720),
        ("CET", -60),
        ("MET", -60),
        ("MEWT", -60),
        ("MEST", -120),
        ("CEST", -120),
        ("MESZ", -120),
        ("FWT", -60),
        ("FST", -120),
        ("EET", -120),
        ("WAST", -420),
        ("WADT", -480),
        ("CCT", -480),
        ("JST", -540),
        ("EAST", -600),
        ("EADT", -660),
        ("GST", -600),
        ("NZT", -720),
        ("NZST", -720),
        ("NZDT", -780),
        ("IDLE", -720),
        ("Z", 0),
    ];

    /// The date in seconds since the Unix epoch, or `None` if it cannot be
    /// read or lacks a day, month or year, or falls before 1583.
    pub fn parse(text: &str) -> Option<i64> {
        let bytes = text.as_bytes();
        let mut when = When::default();
        let mut position = 0;
        let mut parts = 0;
        while position < bytes.len() && parts < 6 {
            while position < bytes.len() && !bytes[position].is_ascii_alphanumeric() {
                position += 1;
            }
            if position >= bytes.len() {
                break;
            }
            if bytes[position].is_ascii_alphabetic() {
                let length = bytes[position..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
                if length >= 10 || !Dates::name(&text[position..position + length], &mut when) {
                    return None;
                }
                position += length;
            } else {
                position = Dates::number(bytes, position, &mut when)?;
            }
            parts += 1;
        }
        let (day, month, year) = (when.day?, when.month?, when.year?);
        if year < 1583 || day > 31 {
            return None;
        }
        let seconds = i64::from(when.seconds.unwrap_or(0));
        let epoch = Dates::days(year, month, day) * 86_400 + seconds;
        Some(epoch + when.offset.unwrap_or(0))
    }

    /// Takes a weekday, month or time zone name into `when`.
    fn name(name: &str, when: &mut When) -> bool {
        const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if when.weekday.is_none() {
            let found = DAYS.iter().position(|day| (name.len() == 3 && day[..3].eq_ignore_ascii_case(name)) || day.eq_ignore_ascii_case(name));
            if let Some(index) = found {
                when.weekday = Some(index as u8);
                return true;
            }
        }
        if when.month.is_none()
            && let Some(index) = MONTHS.iter().position(|month| month.eq_ignore_ascii_case(name))
        {
            when.month = Some(index as u8);
            return true;
        }
        if when.offset.is_none()
            && let Some((_, minutes)) = Dates::ZONES.iter().find(|(zone, _)| zone.eq_ignore_ascii_case(name))
        {
            when.offset = Some(minutes * 60);
            return true;
        }
        false
    }

    /// Takes a time, a number or an offset starting at `start`, returning
    /// where it ends.
    fn number(bytes: &[u8], start: usize, when: &mut When) -> Option<usize> {
        if when.seconds.is_none()
            && let Some((seconds, end)) = Dates::time(bytes, start)
        {
            when.seconds = Some(seconds);
            return Some(end);
        }
        let digits = bytes[start..].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 8 {
            return None;
        }
        let value: u32 = std::str::from_utf8(&bytes[start..start + digits]).ok()?.parse().ok()?;
        let signed = start > 0 && matches!(bytes[start - 1], b'+' | b'-');
        if digits == 4 && signed && when.offset.is_none() && value <= 1400 {
            let offset = i64::from((value / 100) * 60 + value % 100) * 60;
            when.offset = Some(if bytes[start - 1] == b'+' { -offset } else { offset });
        } else if digits == 8 {
            if when.year.is_some() || when.month.is_some() || when.day.is_some() {
                return None;
            }
            let month = (value % 10_000) / 100;
            if month == 0 || month > 12 {
                return None;
            }
            when.year = Some(i64::from(value / 10_000));
            when.month = Some((month - 1) as u8);
            when.day = Some(value % 100);
        } else if when.day.is_none() && value > 0 && value < 32 {
            when.day = Some(value);
        } else if when.year.is_none() {
            let year = i64::from(value);
            when.year = Some(match year {
                0..=69 => year + 2000,
                70..=99 => year + 1900,
                _ => year,
            });
        } else {
            return None;
        }
        Some(start + digits)
    }

    /// Reads `HH:MM[:SS]` at `start`: the seconds into the day, and where it
    /// ends.
    fn time(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
        let mut position = start;
        let two = |position: &mut usize| -> Option<u32> {
            let first = *bytes.get(*position).filter(|b| b.is_ascii_digit())?;
            *position += 1;
            let mut value = u32::from(first - b'0');
            if let Some(second) = bytes.get(*position).filter(|b| b.is_ascii_digit()) {
                value = value * 10 + u32::from(second - b'0');
                *position += 1;
            }
            Some(value)
        };
        let hours = two(&mut position)?;
        if hours >= 24 || bytes.get(position) != Some(&b':') {
            return None;
        }
        position += 1;
        let minutes = two(&mut position)?;
        if minutes >= 60 {
            return None;
        }
        let mut seconds = 0;
        if bytes.get(position) == Some(&b':') {
            position += 1;
            seconds = two(&mut position)?;
            if seconds > 60 {
                return None;
            }
        }
        Some((hours * 3600 + minutes * 60 + seconds, position))
    }

    /// Days from 1970-01-01 to a proleptic Gregorian date.
    pub fn days(year: i64, month: u8, day: u32) -> i64 {
        const CUMULATIVE: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let adjusted = year - i64::from(month <= 1);
        let leap = adjusted.div_euclid(4) - adjusted.div_euclid(100) + adjusted.div_euclid(400) - 477;
        (year - 1970) * 365 + leap + CUMULATIVE[usize::from(month)] + i64::from(day) - 1
    }
}
