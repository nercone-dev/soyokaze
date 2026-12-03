"""Punycode (RFC 3492), the encoding IDNA writes a non-ASCII host label in
after its ``xn--`` prefix.

Wraps the crate's ``codecs::punycode``, so a label encodes here exactly as the
library encodes it on the way to the wire.
"""

import ctypes

from typing import Optional

from .. import ffi
from ..ffi import library

class Punycode:
    """Punycode, as RFC 3492 defines it, with its §5 parameters."""

    BASE: int = 36
    T_MIN: int = 1
    T_MAX: int = 26
    SKEW: int = 38
    DAMP: int = 700
    INITIAL_BIAS: int = 72
    INITIAL_N: int = 0x80

    @classmethod
    def digit(cls, value: int) -> str:
        """The basic code point for a digit value, lowercase (RFC 3492 §5).

        Raises :class:`ValueError` for a value past 35, which has none.
        """
        if not 0 <= value < cls.BASE:
            raise ValueError(f"{value} is not a Punycode digit value")
        return chr(library.soyokaze_punycode_digit(value))

    @classmethod
    def encode(cls, label: str) -> Optional[str]:
        """Encodes a label (RFC 3492 §6.3), without the ``xn--`` prefix.

        ``None`` when a count overflows, which RFC 3492 §6.4 says to report
        rather than wrap.
        """
        encoded = ffi.Library.encoded(label)
        out = ffi.Buffer()
        if not library.soyokaze_punycode_encode(encoded, len(encoded), ctypes.byref(out)):
            return None
        return out.take().decode("ascii")
