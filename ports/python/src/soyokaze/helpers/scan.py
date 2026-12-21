"""Scanning octets a word at a time.

The word-at-a-time primitives the crate's parsers are built out of: finding an
octet, copying a run, and classifying a field value. Nothing here knows what it
is scanning for.
"""

import ctypes

from typing import Optional, Union

from .. import ffi
from ..errors import InvalidError
from ..ffi import library

LANES: int = library.soyokaze_scan_lanes()
"""How many octets one word holds."""

LOW: int = library.soyokaze_scan_low()
"""The word with the low bit of every octet set."""

HIGH: int = library.soyokaze_scan_high()
"""The word with the high bit of every octet set."""

VALUE_CONTROL: int = library.soyokaze_scan_value_control()
""":meth:`Scan.classify_field_value`: an octet below space, or delete."""

VALUE_OBS_TEXT: int = library.soyokaze_scan_value_obs_text()
""":meth:`Scan.classify_field_value`: an octet at or above ``0x80``."""

class Scan:
    """Word-at-a-time scanning over raw octets."""

    @staticmethod
    def holds_zero(word: int) -> int:
        """A word marking which octets of ``word`` are zero."""
        return int(library.soyokaze_scan_holds_zero(word))

    @staticmethod
    def holds_less(word: int, bound: int) -> int:
        """A word marking which octets of ``word`` are below ``bound``."""
        return int(library.soyokaze_scan_holds_less(word, bound))

    @staticmethod
    def marks_zero(word: int) -> int:
        """A word marking which octets of ``word`` are exactly zero."""
        return int(library.soyokaze_scan_marks_zero(word))

    @staticmethod
    def word_at(haystack: Union[str, bytes], offset: int) -> int:
        """The word at ``offset``, read in native order."""
        encoded = ffi.Library.encoded(haystack)
        return int(library.soyokaze_scan_word_at(encoded, len(encoded), offset))

    @staticmethod
    def find(haystack: Union[str, bytes], needle: int) -> Optional[int]:
        """Where ``needle`` first appears, or ``None`` when it does not."""
        encoded = ffi.Library.encoded(haystack)
        found: int = library.soyokaze_scan_find(encoded, len(encoded), needle)
        return None if found < 0 else found

    @staticmethod
    def copy(source: Union[str, bytes]) -> bytes:
        """A copy of ``source``, made the way the crate copies a run of octets.

        The crate's ``Scan.copy(destination, source)`` writes into a slice the caller
        owns; Python has no such slice to hand over, so the copy is returned.
        """
        encoded = ffi.Library.encoded(source)
        destination = (ctypes.c_uint8 * len(encoded))()
        library.soyokaze_scan_copy(destination, len(encoded), encoded, len(encoded))
        return bytes(destination)

    @staticmethod
    def same(left: Union[str, bytes], right: Union[str, bytes]) -> bool:
        """Whether the two runs hold the same octets."""
        encoded_left, encoded_right = ffi.Library.encoded(left), ffi.Library.encoded(right)
        return bool(library.soyokaze_scan_same(encoded_left, len(encoded_left), encoded_right, len(encoded_right)))

    @staticmethod
    def classify_field_value(text: Union[str, bytes]) -> int:
        """The or of :data:`VALUE_CONTROL` and :data:`VALUE_OBS_TEXT` over every octet."""
        encoded = ffi.Library.encoded(text)
        return int(library.soyokaze_scan_classify_field_value(encoded, len(encoded)))

    @staticmethod
    def is_field_value(text: Union[str, bytes]) -> bool:
        """Whether every octet may appear in a field value."""
        encoded = ffi.Library.encoded(text)
        return bool(library.soyokaze_scan_is_field_value(encoded, len(encoded)))

    @staticmethod
    def all_in_class(text: Union[str, bytes], table: Union[str, bytes], mask: int) -> bool:
        """Whether every octet has ``mask`` set in a 256-entry classification table.

        Raises :class:`InvalidError` unless ``table`` is exactly 256 octets,
        one per octet value: the library reads that many from it.
        """
        encoded_text, encoded_table = ffi.Library.encoded(text), ffi.Library.encoded(table)
        if len(encoded_table) != 256:
            raise InvalidError(f"a classification table is 256 octets, not {len(encoded_table)}")
        return bool(library.soyokaze_scan_all_in_class(encoded_text, len(encoded_text), encoded_table, mask))

