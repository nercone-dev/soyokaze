"""Dates: the calendar, and the ``HTTP-date`` that HTTP fields carry.

The crate's ``codecs::date``. :class:`Civil` is a date and time of day in the
proleptic Gregorian calendar, in UTC; :class:`HTTPDate` is the ``HTTP-date``
grammar of RFC 9110 §5.6.7.

Only what the C ABI exports is here: :meth:`Civil.from_days`,
:meth:`HTTPDate.format` and the constants :attr:`HTTPDate.DAYS`,
:attr:`HTTPDate.MONTHS` and :attr:`HTTPDate.LENGTH`. The rest of the crate's
module — reading an ``HTTP-date`` (``HTTPDate::parse``), ``Civil::to_unix``
and the other conversions — has no C function yet, and is not rewritten here
so that it cannot drift from the crate's.
"""

import ctypes

from dataclasses import dataclass
from typing import ClassVar, Tuple

from ..errors import InvalidError
from ..ffi import library

@dataclass(frozen=True)
class Civil:
    """A date and time of day in the proleptic Gregorian calendar, in UTC.

    Month, day, hour, minute and second are as written: January is 1, the
    first of the month is 1. The year is astronomically numbered: 1 BC is 0.
    There are no leap seconds.
    """

    year: int
    """The year, astronomically numbered: 1 BC is 0."""
    month: int
    """The month, 1 to 12."""
    day: int
    """The day of the month, from 1."""
    hour: int
    """The hour, 0 to 23."""
    minute: int
    """The minute, 0 to 59."""
    second: int
    """The second, 0 to 59."""

    @classmethod
    def from_days(cls, days: int) -> "Civil":
        """Midnight of the day ``days`` days after 1970-01-01, which is day 0.

        Every 64-bit count has an answer, so this never fails.
        """
        year, month, day = ctypes.c_int64(), ctypes.c_uint32(), ctypes.c_uint32()
        library.soyokaze_civil_from_days(days, ctypes.byref(year), ctypes.byref(month), ctypes.byref(day))
        return cls(year.value, month.value, day.value, 0, 0, 0)

class HTTPDate:
    """The ``HTTP-date`` grammar of RFC 9110 §5.6.7."""

    MONTHS: ClassVar[Tuple[str, ...]] = tuple(library.soyokaze_month_name(index).text() for index in range(12))
    """Month names as an ``HTTP-date`` spells them, indexed from January."""
    DAYS: ClassVar[Tuple[str, ...]] = tuple(library.soyokaze_day_name(index).text() for index in range(7))
    """Weekday names as ``IMF-fixdate`` and ``asctime-date`` spell them, indexed from Sunday."""
    LENGTH: ClassVar[int] = library.soyokaze_date_length()
    """The length of an ``IMF-fixdate``, which is fixed: ``Sun, 06 Nov 1994 08:49:37 GMT``."""

    @classmethod
    def format(cls, unix_seconds: int) -> str:
        """``unix_seconds`` as an ``IMF-fixdate``, the form RFC 9110 §5.6.7 says a sender MUST generate.

        A time past 9999-12-31 23:59:59 is written as that, since a later year
        would not fit the four digits the grammar gives it. A negative time,
        which the crate's ``u64`` cannot hold, raises
        :class:`InvalidError <soyokaze.errors.InvalidError>`.
        """
        if unix_seconds < 0:
            raise InvalidError("a time before the epoch has no HTTP-date here")
        return library.soyokaze_http_date(unix_seconds).take().decode()
