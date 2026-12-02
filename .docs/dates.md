# Dates

Every date the crate reads or writes goes through one calendar,
`codecs::date::Civil`, the proleptic Gregorian calendar in UTC.

| Item | What it does |
|---|---|
| `Civil` | A date and time of day; `from_days`/`to_days` and `from_unix`/`to_unix` convert to and from days and seconds since 1970-01-01; `is_leap_year`, `days_in_month`, `weekday`, `is_valid` |
| `HTTPDate::parse` / `HTTPDate::write` (`format`) | Read any of the three `HTTP-date` forms (RFC 9110 §5.6.7) / write an `IMF-fixdate` |
| `SetCookie::date` | The RFC 6265 §5.1.1 cookie-date algorithm, which ends in a `Civil` |
| `finalizer::DateCache` | Keeps this thread's `HTTPDate::write` of the current second for the `Date` field |

## Why one calendar

The leap-year rule, the month lengths and Howard Hinnant's day-count formulas
were once written out three times: in `cookies.rs`, in `codecs/date.rs` (for
reading) and in `finalizer.rs` (for writing, in a different style and with a
month table of its own). Copies like that drift; the writing side, for one,
cut the year to 9999 but kept the month and day, which named a date that does
not exist with the wrong weekday. Now each rule is written once.

Reading and writing an `HTTP-date` sit together on `HTTPDate`, as encoders and
decoders sit together elsewhere in `codecs`. `DateCache` only caches.

## Decisions

- **`year: i64`, the rest `u8`.** Any `i64` of seconds or days has a `Civil`,
  so `from_unix` and `from_days` never fail. `from_days` adds the epoch offset
  after splitting the count into 400-year eras, which keeps `i64::MIN` and
  `i64::MAX` from overflowing; this matters because the C ABI's
  `soyokaze_civil_from_days` passes in any value a caller gives it, and an
  overflow panic there would abort the process.
- **`to_unix` and `to_days` return `Option`.** The fields are public, so a
  `Civil` can name 30 February or a year no `i64` of seconds reaches. Both are
  refused rather than computed with checked arithmetic hidden behind a
  constructor. A private-field type with a validating constructor was
  considered; it would make every reader write accessors for six numbers.
- **No leap seconds.** Second 60 is invalid. RFC 9110's grammar writes
  `second` as any `2DIGIT`, but seconds since the epoch (POSIX time) do not
  count leap seconds, so `:60` has no value to read as; `HTTPDate::parse`
  refuses it, as it did before. RFC 6265 §5.1.1 step 5 refuses a second above
  59 outright. Reading `:60` as `:59` was considered and not done: no sender
  writes leap seconds in practice, and refusing is the safe direction for
  validators such as `If-Modified-Since`.
- **The cookie-date grammar stays in `cookies.rs`.** RFC 6265's algorithm is
  deliberately looser than `HTTP-date` (any token order, any case, one-digit
  fields, two-digit years widened differently) and would accept dates HTTP
  must not. Only the calendar, and the month names (`HTTPDate::MONTHS`, matched
  case-insensitively by the first three letters), are shared. The year bound
  of 1601 is the cookie algorithm's own; the day and time bounds and "no such
  date" are `Civil::to_unix`'s.
- **Writing past 9999.** `IMF-fixdate` has a four-digit year, so a later time
  is written as `HTTPDate::MAX`, 9999-12-31 23:59:59. Clamping the seconds
  rather than the year keeps the date real and the weekday right.
- **`DateCache` is a zero-sized handle.** The cache is a thread-local, so
  every handle is the same and `DateCache::shared()` — a `OnceLock` around a
  value with no data — was dropped; a connection passes `&DateCache`. The
  C ABI keeps a null cache meaning "the library's", which is the same thing.
- **`DateCache::format` stays** as a forward to `HTTPDate::format` because
  existing callers (`responses.rs`, benches, tests) name it.
