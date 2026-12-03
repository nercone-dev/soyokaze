"""Percent-encoding and the ``application/x-www-form-urlencoded`` format.

Wraps the crate's ``codecs::percent``: :class:`Percent` decodes and encodes
octets as ``%XX`` triplets (RFC 3986 §2.1), and :class:`Form` reads and writes
the name and value lists a query string or a form body carries (WHATWG URL
Standard §5), which is what browsers send.
"""

import ctypes

from typing import Callable, List, Optional, Sequence, Tuple, Union

from .. import ffi
from ..ffi import library

class Percent:
    """Percent-encoding, as RFC 3986 §2.1 and the WHATWG URL Standard §1.3 define it."""

    @classmethod
    def hex_value(cls, digit: int) -> Optional[int]:
        """The value of one hexadecimal digit (an octet), or ``None`` for anything else."""
        value: int = library.soyokaze_percent_hex_value(digit)
        return None if value < 0 else value

    @classmethod
    def decode(cls, data: Union[str, bytes]) -> bytes:
        """Decodes every ``%XX`` triplet in ``data``.

        A ``%`` not followed by two hexadecimal digits is kept as it is, so
        decoding never fails. The result is octets, since a triplet can stand
        for any octet; see :meth:`decode_text` for text.
        """
        encoded = ffi.Library.encoded(data)
        return library.soyokaze_percent_decode(encoded, len(encoded)).take()

    @classmethod
    def decode_text(cls, data: Union[str, bytes]) -> str:
        """:meth:`decode`, read as UTF-8, with what is not UTF-8 read as U+FFFD."""
        return cls.decode(data).decode("utf-8", "replace")

    @classmethod
    def encode(cls, data: Union[str, bytes], keep: Callable[[int], bool]) -> str:
        """Encodes every octet of ``data`` that ``keep`` does not accept as a
        ``%XX`` triplet with uppercase digits.

        An octet of 0x80 or above is always encoded, whatever ``keep`` says,
        since a URI is ASCII (RFC 3986 §2).
        """
        encoded = ffi.Library.encoded(data)
        failures: List[BaseException] = []

        def kept(context: Optional[int], octet: int) -> bool:
            try:
                return bool(keep(octet))
            except BaseException as failure:
                failures.append(failure)
                return False

        callback = ffi.PERCENT_KEEP(kept)
        result = library.soyokaze_percent_encode(encoded, len(encoded), callback, None).take()
        if failures:
            raise failures[0]
        return result.decode("ascii")

    @classmethod
    def form_safe(cls, octet: int) -> bool:
        """Whether the ``application/x-www-form-urlencoded`` encode set leaves
        an octet as it is: ASCII letters and digits, and ``*``, ``-``, ``.``
        and ``_``."""
        return library.soyokaze_percent_form_safe(octet)

class Form:
    """The ``application/x-www-form-urlencoded`` format, which is what a
    query string and a submitted HTML form carry."""

    @classmethod
    def parse(cls, data: str) -> List[Tuple[str, str]]:
        """Reads the name and value pairs out of ``data``, in order.

        The WHATWG URL Standard §5.1 parser: split on ``&``, empty pieces
        skipped, each piece split at its first ``=`` (one without is a name
        with an empty value), and each side decoded with :meth:`decode_part`.
        Names may repeat, and every pair is kept.
        """
        pairs: List[Tuple[str, str]] = []
        for piece in data.split("&"):
            if not piece:
                continue
            name, _, value = piece.partition("=")
            pairs.append((cls.decode_part(name), cls.decode_part(value)))
        return pairs

    @classmethod
    def build(cls, pairs: Sequence[Tuple[str, str]]) -> str:
        """Writes name and value pairs out, in order: the WHATWG URL Standard
        §5.2 serializer, which :meth:`parse` reads back to the same pairs."""
        names, values, keepalive = cls.slices(pairs)
        return library.soyokaze_form_build(names, values, len(pairs)).take().decode("ascii")

    @classmethod
    def extend(cls, target: str, pairs: Sequence[Tuple[str, str]]) -> str:
        """``target`` — a URL or a request target — with ``pairs`` added to the
        end of its query, written as :meth:`build` writes them.

        The pairs already in the query are kept, and so is a fragment, which
        stays after the query (RFC 3986 §3).
        """
        encoded = ffi.Library.encoded(target)
        names, values, keepalive = cls.slices(pairs)
        return library.soyokaze_form_extend(encoded, len(encoded), names, values, len(pairs)).take().decode()

    @classmethod
    def decode_part(cls, part: str) -> str:
        """One name or value, with ``+`` read as a space and then percent-decoded."""
        encoded = ffi.Library.encoded(part)
        return library.soyokaze_form_decode_part(encoded, len(encoded)).take().decode("utf-8", "replace")

    @classmethod
    def encode_part(cls, part: str) -> str:
        """One name or value, percent-encoded with a space written as ``+``."""
        encoded = ffi.Library.encoded(part)
        return library.soyokaze_form_encode_part(encoded, len(encoded)).take().decode("ascii")

    @classmethod
    def slices(cls, pairs: Sequence[Tuple[str, str]]) -> Tuple["ctypes.Array[ffi.Slice]", "ctypes.Array[ffi.Slice]", List[ffi.Slice]]:
        """The names and the values of ``pairs`` as two arrays of slices, side
        by side, and the slices themselves, which keep the octets alive."""
        names = [ffi.Slice.of(ffi.Library.encoded(name)) for name, _ in pairs]
        values = [ffi.Slice.of(ffi.Library.encoded(value)) for _, value in pairs]
        return (ffi.Slice * len(pairs))(*names), (ffi.Slice * len(pairs))(*values), names + values
