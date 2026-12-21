"""The HPACK and QPACK Huffman code.

One code serves both compression formats, as in the crate. The code table
itself is here, symbol by symbol, alongside the whole-string encode and decode.
"""

import ctypes
import enum

from typing import List, Union

from .. import ffi
from ..errors import ProtocolError
from ..ffi import library

EOS: int = library.soyokaze_huffman_eos()
"""The end-of-string symbol, which never appears in a well-formed encoding."""

class Symbol:
    """One code word: ``length`` bits, right-aligned in ``code``."""

    code: int
    length: int

    def __init__(self, code: int, length: int) -> None:
        self.code = code
        self.length = length

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Symbol) and (self.code, self.length) == (other.code, other.length)

    def __hash__(self) -> int:
        return hash((self.code, self.length))

    def __repr__(self) -> str:
        return f"Symbol({self.code:#x}, {self.length})"

class DecodeError(enum.IntEnum):
    """Why a Huffman string would not decode."""

    OK = 0
    INVALID_PADDING = 1
    UNKNOWN_SYMBOL = 2
    INVALID = 3

    def message(self) -> str:
        """A fixed description of the error."""
        return library.soyokaze_huffman_error_message(int(self)).text() or ""

class Huffman:
    """The Huffman code HPACK and QPACK share (RFC 7541 Appendix B)."""

    @staticmethod
    def table() -> List[Symbol]:
        """The code word for each octet, and for :data:`EOS` at the end."""
        return [Huffman.symbol(index) for index in range(library.soyokaze_huffman_table_len())]

    @staticmethod
    def symbol(index: int) -> Symbol:
        """The code word for ``index``, which runs up to and including :data:`EOS`."""
        built = library.soyokaze_huffman_symbol(index)
        return Symbol(built.code, built.length)

    @staticmethod
    def encoded_len(input: Union[str, bytes]) -> int:
        """How many octets :meth:`encode` will produce, padding included."""
        data = ffi.Library.encoded(input)
        return int(library.soyokaze_huffman_encoded_len(data, len(data)))

    @staticmethod
    def encode(input: Union[str, bytes]) -> bytes:
        """Huffman-encodes octets."""
        data = ffi.Library.encoded(input)
        return library.soyokaze_huffman_encode(data, len(data)).take()

    @staticmethod
    def decode(input: Union[str, bytes]) -> bytes:
        """Huffman-decodes octets, raising :class:`ProtocolError` on a bad sequence."""
        data = ffi.Library.encoded(input)
        out, error = ffi.Buffer(), ctypes.c_int32()
        if not library.soyokaze_huffman_decode(data, len(data), ctypes.byref(out), ctypes.byref(error)):
            raise ProtocolError(DecodeError(error.value).message())
        return out.take()

