"""Base64: the standard alphabet with padding.

Wraps the crate's own implementation, so what the library puts on the wire is
exactly what these produce. Encoding always pads; decoding is strict, so a
``Sec-WebSocket-Key`` cannot be written more than one way.
"""

import ctypes
import enum

from typing import Optional, Union

from .. import ffi
from ..errors import InvalidError
from ..ffi import library

ALPHABET: Optional[bytes] = library.soyokaze_base64_alphabet().bytes()
"""The standard alphabet, indexed by sextet value."""

PAD: int = library.soyokaze_base64_pad()
"""The padding symbol."""

INVALID: int = library.soyokaze_base64_invalid()
"""The :data:`VALUES` entry for an octet that is not in the alphabet."""

VALUES: Optional[bytes] = library.soyokaze_base64_values().bytes()
"""The sextet value of each octet, or :data:`INVALID`."""

class DecodeError(enum.IntEnum):
    """Why base64 text would not decode."""

    OK = 0
    INVALID_LENGTH = 1
    INVALID_SYMBOL = 2
    INVALID_PADDING = 3
    INVALID = 4

    def message(self) -> str:
        """A fixed description of the error."""
        return library.soyokaze_base64_error_message(int(self)).text() or ""

class Base64:
    """Strict, padded base64 with the standard alphabet."""

    @staticmethod
    def symbol(value: int) -> int:
        """The symbol for a sextet; only the low six bits of ``value`` are read."""
        return int(library.soyokaze_base64_symbol(value))

    @staticmethod
    def value(symbol: int) -> Optional[int]:
        """The sextet a symbol stands for, or ``None`` when it is outside the alphabet."""
        sextet: int = library.soyokaze_base64_value(symbol)
        return None if sextet < 0 else sextet

    @staticmethod
    def encoded_len(input: Union[str, bytes]) -> int:
        """How many octets :meth:`encode` will produce, padding included."""
        data = ffi.Library.encoded(input)
        return int(library.soyokaze_base64_encoded_len(data, len(data)))

    @staticmethod
    def sextets(group: Union[str, bytes]) -> int:
        """The 24 bits one four-symbol group stands for.

        Raises :class:`InvalidError` when the group is not four valid symbols.
        """
        encoded = ffi.Library.encoded(group)
        out, error, detail = ctypes.c_uint32(), ctypes.c_int32(), ctypes.c_uint64()
        if not library.soyokaze_base64_sextets(encoded, len(encoded), ctypes.byref(out), ctypes.byref(error), ctypes.byref(detail)):
            raise InvalidError(f"{DecodeError(error.value).message()} ({detail.value})")
        return out.value

    @staticmethod
    def encode(input: Union[str, bytes]) -> str:
        """Encodes octets as base64 text."""
        data = ffi.Library.encoded(input)
        return library.soyokaze_base64_encode(data, len(data)).take().decode()

    @staticmethod
    def decode(input: Union[str, bytes]) -> bytes:
        """Decodes base64 text, raising :class:`InvalidError` when it is not valid."""
        encoded = ffi.Library.encoded(input)
        out, error, detail = ffi.Buffer(), ctypes.c_int32(), ctypes.c_uint64()
        if not library.soyokaze_base64_decode(encoded, len(encoded), ctypes.byref(out), ctypes.byref(error), ctypes.byref(detail)):
            raise InvalidError(f"{DecodeError(error.value).message()} ({detail.value})")
        return out.take()

