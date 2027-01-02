"""The field vocabulary HPACK and QPACK share.

One field is a :class:`HeaderField`: a name, a value, and whether it must
never be indexed. An encoder takes a section as a list of them and a decoder
hands one back; :mod:`hpack` and :mod:`qpack` both cross the boundary with
these.

The wire primitives the two formats are built out of are here as well:
:class:`Integer` is the prefixed integer, :class:`StringLiteral` is how either
format writes a name or a value, and :class:`StaticIndex` is the reverse index a
static table is looked up through.
"""

import ctypes
import enum

from typing import ClassVar, Iterable, Iterator, List, Optional, Tuple, Union

from .. import ffi
from ..errors import ProtocolError
from ..ffi import library

class Error(enum.IntEnum):
    """Why a wire primitive would not decode."""

    OK = 0
    INTEGER_OVERFLOW = 1
    INCOMPLETE = 2
    HUFFMAN_INVALID_PADDING = 3
    HUFFMAN_UNKNOWN_SYMBOL = 4
    INVALID = 5
    NAME = 6

    def message(self) -> str:
        """A fixed description of the error."""
        return library.soyokaze_fields_error_message(int(self)).text() or ""

class HeaderField:
    """One field: a name and a value, and whether it must never be indexed.

    ``never_indexed`` is set on a field that arrived in a never-indexed
    representation (RFC 7541 §6.2.3, RFC 9204 §4.5.4), and an encoder handed
    the field sends it that way again. The constructor is the crate's
    ``HeaderField::new``, with ``never_indexed`` standing in for
    ``with_never_indexed``.

    A value may be given as ``str`` (sent as UTF-8) or ``bytes``; a decoder
    hands every value back as ``bytes``, exactly as it was sent, since a value
    may carry ``obs-text`` (RFC 9110 §5.5) that no ``str`` stands for. Two
    fields are equal when their octets are, whichever form each was given in.
    """

    OVERHEAD: ClassVar[int] = library.soyokaze_field_overhead()
    """How many octets a field is charged beyond its name and value."""

    SENSITIVE: ClassVar[Tuple[str, ...]] = tuple(
        library.soyokaze_field_sensitive_name(index).text() or ""
        for index in range(library.soyokaze_field_sensitive_count())
    )
    """The field names that carry a credential and must never be indexed."""

    def __init__(self, name: Union[str, bytes], value: Union[str, bytes], never_indexed: bool = False) -> None:
        self.name: Union[str, bytes] = name
        self.value: Union[str, bytes] = value
        self.never_indexed: bool = never_indexed

    def with_never_indexed(self, never_indexed: bool) -> "HeaderField":
        """The same field with ``never_indexed`` set as given."""
        return HeaderField(self.name, self.value, never_indexed)

    def size(self) -> int:
        """What the field costs the dynamic table: its octets plus the overhead."""
        name, value = ffi.Library.encoded(self.name), ffi.Library.encoded(self.value)
        return int(library.soyokaze_field_size(name, len(name), value, len(value)))

    def sensitive(self) -> bool:
        """Whether the field carries a credential and must never be indexed."""
        name = ffi.Library.encoded(self.name)
        return bool(library.soyokaze_field_is_sensitive(name, len(name)))

    def indexable(self) -> bool:
        """Whether an encoder may index the field: not when it is marked
        never-indexed, and not when it carries a credential."""
        return not self.never_indexed and not self.sensitive()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HeaderField):
            return False
        mine = (ffi.Library.encoded(self.name), ffi.Library.encoded(self.value), self.never_indexed)
        theirs = (ffi.Library.encoded(other.name), ffi.Library.encoded(other.value), other.never_indexed)
        return mine == theirs

    def __iter__(self) -> Iterator[Union[str, bytes]]:
        return iter((self.name, self.value))

    def __repr__(self) -> str:
        if self.never_indexed:
            return f"HeaderField({self.name!r}, {self.value!r}, never_indexed=True)"
        return f"HeaderField({self.name!r}, {self.value!r})"

class Fields:
    """The ``soyokaze_fields_t`` handle a section of :class:`HeaderField`
    values crosses the C ABI in, never-indexed marks included."""

    @classmethod
    def handle(cls, fields: Iterable[HeaderField]) -> ctypes.c_void_p:
        """A new ``soyokaze_fields_t`` holding ``fields``, marks included.

        The caller frees it with ``soyokaze_fields_free``.
        """
        handle = ctypes.c_void_p(library.soyokaze_fields_new())

        try:
            for index, field in enumerate(fields):
                name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
                if not library.soyokaze_fields_append(handle, name, len(name), value, len(value)):
                    raise ProtocolError("a field name is not UTF-8")
                library.soyokaze_fields_set_never_indexed(handle, index, bool(field.never_indexed))
        except BaseException:
            # Whatever a field's own text, or the iterable, raises.
            library.soyokaze_fields_free(handle)
            raise

        return handle

    @classmethod
    def taken(cls, handle: Union[int, ctypes.c_void_p]) -> List[HeaderField]:
        """The :class:`HeaderField` values a ``soyokaze_fields_t`` holds, marks
        included, releasing it as they are read."""
        fields = [
            HeaderField(
                library.soyokaze_fields_name(handle, index).text() or "",
                library.soyokaze_fields_value(handle, index).bytes() or b"",
                library.soyokaze_fields_never_indexed(handle, index),
            )
            for index in range(library.soyokaze_fields_count(handle))
        ]
        library.soyokaze_fields_free(handle)
        return fields

class Integer:
    """The prefixed integer representation both HPACK and QPACK are built out of."""

    @classmethod
    def limit(cls, prefix_bits: int) -> int:
        """The largest value a prefix of ``prefix_bits`` can hold on its own."""
        return int(library.soyokaze_integer_limit(prefix_bits))

    @classmethod
    def encode(cls, value: int, prefix_bits: int, flags: int) -> bytes:
        """Encodes a prefixed integer, ``flags`` filling the bits above the prefix.

        ``flags`` has no default, as in the crate: every representation that
        uses a prefixed integer sets those bits to something of its own.
        """
        return library.soyokaze_integer_encode(value, prefix_bits, flags).take()

    @classmethod
    def decode(cls, input: Union[str, bytes], prefix_bits: int) -> Tuple[int, int]:
        """Decodes a prefixed integer, returning ``(read, value)``."""
        data = ffi.Library.encoded(input)
        out, read, error = ctypes.c_uint64(), ctypes.c_size_t(), ctypes.c_int32()
        if not library.soyokaze_integer_decode(data, len(data), prefix_bits, ctypes.byref(out), ctypes.byref(read), ctypes.byref(error)):
            raise ProtocolError(Error(error.value).message())
        return read.value, out.value

class StringLiteral:
    """How either format writes a field name or value out."""

    @classmethod
    def prefers_huffman(cls, value: Union[str, bytes]) -> bool:
        """Whether Huffman coding would make the value shorter."""
        encoded = ffi.Library.encoded(value)
        return bool(library.soyokaze_string_prefers_huffman(encoded, len(encoded)))

    @classmethod
    def max_prefix_bits(cls) -> int:
        """The widest prefix a string literal can be written with.

        The bit just above the prefix carries the Huffman mark, so an
        eight-bit prefix would leave no room for it. Anything wider names no
        representation, and the calls below refuse it.
        """
        return int(library.soyokaze_string_max_prefix_bits())

    @classmethod
    def encode(cls, value: Union[str, bytes], prefix_bits: int, flags: int, huffman: bool) -> bytes:
        """Encodes a string literal with the coding ``huffman`` picks.

        ``flags`` fills the bits above the Huffman mark; it and ``huffman``
        have no default, as in the crate.
        """
        encoded = ffi.Library.encoded(value)
        return library.soyokaze_string_encode(encoded, len(encoded), prefix_bits, flags, huffman).take()

    @classmethod
    def encode_shorter(cls, value: Union[str, bytes], prefix_bits: int, flags: int) -> bytes:
        """Encodes a string literal with whichever coding comes out shorter."""
        encoded = ffi.Library.encoded(value)
        return library.soyokaze_string_encode_shorter(encoded, len(encoded), prefix_bits, flags).take()

    @classmethod
    def decode(cls, input: Union[str, bytes], prefix_bits: int) -> Tuple[int, bytes]:
        """Decodes a string literal, returning ``(read, octets)``."""
        data = ffi.Library.encoded(input)
        out, read, error = ffi.Buffer(), ctypes.c_size_t(), ctypes.c_int32()
        if not library.soyokaze_string_decode(data, len(data), prefix_bits, ctypes.byref(out), ctypes.byref(read), ctypes.byref(error)):
            raise ProtocolError(Error(error.value).message())
        return read.value, out.take()

class StaticIndex:
    """A reverse index over a static table: field to index.

    Borrowed from the library rather than owned, so nothing here is freed.
    """

    handle: int

    def __init__(self, handle: int) -> None:
        self.handle = handle

    def lookup(self, name: Union[str, bytes], value: Union[str, bytes]) -> Tuple[Optional[int], Optional[int]]:
        """Looks a field up.

        Returns ``(first, exact)``: the lowest index carrying the name, and the
        index carrying both name and value. Either is ``None`` when there is
        none.
        """
        encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        first, exact = ctypes.c_int64(), ctypes.c_int64()
        library.soyokaze_static_index_lookup(self.handle, encoded_name, len(encoded_name), encoded_value, len(encoded_value), ctypes.byref(first), ctypes.byref(exact))
        return (None if first.value < 0 else first.value), (None if exact.value < 0 else exact.value)
