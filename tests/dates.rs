//! `Civil` and `HTTPDate`, against the Gregorian calendar and RFC 9110 §5.6.7.
//!
//! Expected instants were computed independently (Python's `calendar.timegm`),
//! not with this crate.

use soyokaze::codecs::date::{Civil, HTTPDate};

/// 2026-12-02, which a two-digit year is judged against.
const NOW: u64 = 1_796_169_600;

fn civil(year: i64, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Civil {
    Civil { year, month, day, hour, minute, second }
}

/// The Gregorian leap-year rule, written out here rather than taken from the
/// crate.
fn leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// The day after `(year, month, day)`, by the Gregorian month lengths.
fn next(year: i64, month: u8, day: u8) -> (i64, u8, u8) {
    let length = match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };

    match (month, day) {
        (12, 31) => (year + 1, 1, 1),
        (_, day) if day == length => (year, month + 1, 1),
        _ => (year, month, day + 1),
    }
}

#[test]
fn leap_years_follow_the_gregorian_rule() {
    assert!(Civil::is_leap_year(2000), "a multiple of 400 is a leap year");
    assert!(!Civil::is_leap_year(1900), "a century not a multiple of 400 is not");
    assert!(Civil::is_leap_year(2024));
    assert!(!Civil::is_leap_year(2023));
    assert!(!Civil::is_leap_year(2100));
    assert!(Civil::is_leap_year(1600));
    assert!(Civil::is_leap_year(0), "year 0 (1 BC) is a multiple of 400");
    assert!(Civil::is_leap_year(-4));
    assert!(!Civil::is_leap_year(-1));
}

#[test]
fn months_have_their_lengths() {
    let lengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (index, length) in lengths.into_iter().enumerate() {
        assert_eq!(Civil::days_in_month(2023, index as u8 + 1), Some(length), "month {}", index + 1);
    }

    assert_eq!(Civil::days_in_month(2024, 2), Some(29));
    assert_eq!(Civil::days_in_month(2000, 2), Some(29));
    assert_eq!(Civil::days_in_month(1900, 2), Some(28));
    assert_eq!(Civil::days_in_month(2023, 0), None);
    assert_eq!(Civil::days_in_month(2023, 13), None);
}

#[test]
fn february_29_exists_only_in_a_leap_year() {
    assert_eq!(civil(2000, 2, 29, 0, 0, 0).to_unix(), Some(951_782_400));
    assert_eq!(civil(2024, 2, 29, 12, 0, 0).to_unix(), Some(1_709_208_000));
    assert_eq!(civil(1900, 2, 29, 0, 0, 0).to_unix(), None);
    assert_eq!(civil(2023, 2, 29, 0, 0, 0).to_unix(), None);

    assert_eq!(Civil::from_unix(951_782_400), civil(2000, 2, 29, 0, 0, 0));
    assert_eq!(Civil::from_unix(-2_203_977_600 + 86_400), civil(1900, 3, 1, 0, 0, 0), "1900-02-28 is followed by March 1");
}

#[test]
fn known_instants_convert_both_ways() {
    for (date, seconds) in [
        (civil(1970, 1, 1, 0, 0, 0), 0),
        (civil(1969, 12, 31, 23, 59, 59), -1),
        (civil(1994, 11, 6, 8, 49, 37), 784_111_777),
        (civil(1999, 12, 31, 23, 59, 59), 946_684_799),
        (civil(2000, 1, 1, 0, 0, 0), 946_684_800),
        (civil(2038, 1, 19, 3, 14, 7), 2_147_483_647),
        (civil(9999, 12, 31, 23, 59, 59), 253_402_300_799),
        (civil(1601, 1, 1, 0, 0, 0), -11_644_473_600),
        (civil(1, 1, 1, 0, 0, 0), -62_135_596_800),
    ] {
        assert_eq!(date.to_unix(), Some(seconds), "{date:?}");
        assert_eq!(Civil::from_unix(seconds), date, "{seconds}");
    }
}

#[test]
fn every_day_from_year_1_to_9999_follows_the_one_before() {
    // Walk the calendar a day at a time from 0001-01-01 (day -719162) to
    // 9999-12-31, checking each day against the Gregorian successor.
    let mut expected = (1, 1, 1);
    let mut days = -719_162;

    loop {
        let date = Civil::from_days(days);
        assert_eq!((date.year, date.month, date.day), expected, "day {days}");
        assert_eq!((date.hour, date.minute, date.second), (0, 0, 0));
        assert_eq!(date.to_days(), Some(days));

        if expected == (9999, 12, 31) {
            break;
        }

        expected = next(expected.0, expected.1, expected.2);
        days += 1;
    }

    assert_eq!(days, 2_932_896, "9999-12-31 is day 2932896");
}

#[test]
fn unix_seconds_round_trip() {
    let mut seconds = -62_135_596_800;
    while seconds <= 253_402_300_799 {
        let date = Civil::from_unix(seconds);
        assert!(date.is_valid(), "{seconds} gave {date:?}");
        assert_eq!(date.to_unix(), Some(seconds));
        seconds += 9_999_991;
    }

    for seconds in [0, -1, 1, 86_399, 86_400, -86_400, -86_401, 2_147_483_647, 2_147_483_648, 253_402_300_799, i64::MAX, i64::MIN + 86_400] {
        assert_eq!(Civil::from_unix(seconds).to_unix(), Some(seconds), "{seconds}");
    }
}

#[test]
fn extreme_values_do_not_panic() {
    let _ = Civil::from_unix(i64::MIN).to_unix();
    let _ = Civil::from_days(i64::MIN).to_days();
    let _ = Civil::from_days(i64::MAX).to_days();
    let _ = Civil::weekday(i64::MIN);
    let _ = Civil::weekday(i64::MAX);
    assert_eq!(civil(i64::MAX, 12, 31, 23, 59, 59).to_unix(), None);

    // Every day `from_days` gives back maps to that day again, and every
    // instant `from_unix` gives back to that instant, out to the ends of `i64`.
    for days in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        assert_eq!(Civil::from_days(days).to_days(), Some(days), "day {days}");
    }
    for seconds in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        assert_eq!(Civil::from_unix(seconds).to_unix(), Some(seconds), "second {seconds}");
    }
    assert_eq!(civil(i64::MIN, 1, 1, 0, 0, 0).to_unix(), None);
}

#[test]
fn dates_and_times_that_do_not_exist_are_refused() {
    for date in [
        civil(2023, 0, 1, 0, 0, 0),
        civil(2023, 13, 1, 0, 0, 0),
        civil(2023, 1, 0, 0, 0, 0),
        civil(2023, 1, 32, 0, 0, 0),
        civil(2023, 4, 31, 0, 0, 0),
        civil(2023, 1, 1, 24, 0, 0),
        civil(2023, 1, 1, 0, 60, 0),
        civil(2023, 1, 1, 0, 0, 60),
    ] {
        assert!(!date.is_valid(), "{date:?}");
        assert_eq!(date.to_unix(), None, "{date:?}");
    }
}

#[test]
fn weekdays_count_from_sunday() {
    assert_eq!(Civil::weekday(0), 4, "1970-01-01 was a Thursday");
    assert_eq!(Civil::weekday(-1), 3, "1969-12-31 was a Wednesday");
    assert_eq!(Civil::weekday(-719_162), 1, "0001-01-01 was a Monday");
    assert_eq!(Civil::weekday(2_932_896), 5, "9999-12-31 is a Friday");
}

#[test]
fn the_imf_fixdate_is_written() {
    // RFC 9110 §5.6.7's example.
    assert_eq!(HTTPDate::format(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(HTTPDate::format(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(HTTPDate::format(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    assert_eq!(HTTPDate::format(1_709_208_000), "Thu, 29 Feb 2024 12:00:00 GMT");
    assert_eq!(HTTPDate::format(2_147_483_647), "Tue, 19 Jan 2038 03:14:07 GMT");
    assert_eq!(HTTPDate::format(253_402_300_799), "Fri, 31 Dec 9999 23:59:59 GMT");

    let mut out = [0; HTTPDate::LENGTH];
    HTTPDate::write(784_111_777, &mut out);
    assert_eq!(&out, b"Sun, 06 Nov 1994 08:49:37 GMT");
}

#[test]
fn a_date_past_year_9999_is_written_as_the_last_second_there_is() {
    // `year = 4DIGIT`: a later year has no IMF-fixdate.
    assert_eq!(HTTPDate::format(253_402_300_800), "Fri, 31 Dec 9999 23:59:59 GMT");
    assert_eq!(HTTPDate::format(u64::MAX), "Fri, 31 Dec 9999 23:59:59 GMT");
}

#[test]
fn what_is_written_reads_back() {
    let mut seconds = 0;
    while seconds <= HTTPDate::MAX {
        let text = HTTPDate::format(seconds);
        assert_eq!(text.len(), HTTPDate::LENGTH);
        assert_eq!(HTTPDate::parse(&text, NOW), Some(seconds), "{text}");
        seconds += 99_999_989;
    }
}

#[test]
fn the_three_forms_of_rfc_9110_are_read() {
    // RFC 9110 §5.6.7's example, in each of its three forms.
    assert_eq!(HTTPDate::parse("Sun, 06 Nov 1994 08:49:37 GMT", NOW), Some(784_111_777));
    assert_eq!(HTTPDate::parse("Sunday, 06-Nov-94 08:49:37 GMT", NOW), Some(784_111_777));
    assert_eq!(HTTPDate::parse("Sun Nov  6 08:49:37 1994", NOW), Some(784_111_777));
    assert_eq!(HTTPDate::parse("Thu Feb 29 12:00:00 2024", NOW), Some(1_709_208_000));
    assert_eq!(HTTPDate::parse("Thursday, 29-Feb-24 12:00:00 GMT", NOW), Some(1_709_208_000));
}

#[test]
fn february_29_is_read_only_in_a_leap_year() {
    assert_eq!(HTTPDate::parse("Tue, 29 Feb 2000 00:00:00 GMT", NOW), Some(951_782_400));
    assert_eq!(HTTPDate::parse("Thu, 29 Feb 2024 12:00:00 GMT", NOW), Some(1_709_208_000));
    assert_eq!(HTTPDate::parse("Thu, 29 Feb 1900 00:00:00 GMT", NOW), None);
    assert_eq!(HTTPDate::parse("Wed, 29 Feb 2023 00:00:00 GMT", NOW), None);
    assert_eq!(HTTPDate::parse("Wed Feb 29 00:00:00 2023", NOW), None);
}

#[test]
fn an_http_date_is_case_sensitive() {
    // §5.6.7: "HTTP-date is case sensitive."
    for text in ["sun, 06 Nov 1994 08:49:37 GMT", "Sun, 06 NOV 1994 08:49:37 GMT", "Sun, 06 Nov 1994 08:49:37 gmt", "sunday, 06-Nov-94 08:49:37 GMT"] {
        assert_eq!(HTTPDate::parse(text, NOW), None, "{text:?}");
    }
}

#[test]
fn a_leap_second_is_read_as_the_last_second_of_its_day() {
    // §5.6.7: second = 2DIGIT, "00:00:00 - 23:59:60 (leap second)". A leap
    // second was inserted at the end of 2016-12-31; 2016-12-31T23:59:59Z is
    // 1483228799 (calendar.timegm), and seconds since the epoch have no
    // place for the leap second but that one.
    for text in ["Sat, 31 Dec 2016 23:59:60 GMT", "Saturday, 31-Dec-16 23:59:60 GMT", "Sat Dec 31 23:59:60 2016"] {
        assert_eq!(HTTPDate::parse(text, NOW), Some(1_483_228_799), "{text:?}");
    }
}

#[test]
fn a_second_past_the_grammars_range_is_refused() {
    // §5.6.7 gives time-of-day the range 00:00:00 to 23:59:60.
    for text in ["Sat, 31 Dec 2016 23:59:61 GMT", "Sat, 31 Dec 2016 23:59:99 GMT", "Sat Dec 31 23:60:00 2016", "Sunday, 01-Jan-17 24:00:00 GMT"] {
        assert_eq!(HTTPDate::parse(text, NOW), None, "{text:?}");
    }
}

#[test]
fn a_leap_second_is_never_written() {
    // §5.6.7: a sender generates IMF-fixdate; nothing it writes names
    // second 60, whatever it was given.
    assert_eq!(HTTPDate::format(1_483_228_799), "Sat, 31 Dec 2016 23:59:59 GMT");
    assert_eq!(HTTPDate::format(1_483_228_800), "Sun, 01 Jan 2017 00:00:00 GMT");
}

#[test]
fn an_rfc850_date_is_judged_as_a_timestamp_and_not_by_its_year_alone() {
    // RFC 9110 §5.6.7: "a timestamp that appears to be more than 50 years in
    // the future" is in the most recent past year with the same last two
    // digits. At 2026-01-01 00:00:00, 2076-01-01 00:00:00 is 50 years away
    // and one second later is more.
    let now = 1_767_225_600;
    let year = |text: &str| HTTPDate::parse(text, now).map(HTTPDate::year_of);

    assert_eq!(year("Wednesday, 01-Jan-76 00:00:00 GMT"), Some(2076));
    assert_eq!(year("Wednesday, 01-Jan-76 00:00:01 GMT"), Some(1976));
    assert_eq!(year("Friday, 31-Dec-76 00:00:00 GMT"), Some(1976));
    assert_eq!(year("Tuesday, 31-Dec-75 23:59:59 GMT"), Some(2075));
}
