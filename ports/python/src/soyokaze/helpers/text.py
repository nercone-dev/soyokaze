"""The compact string the crate holds field names and other text in.

:class:`Text` stores a short string inside itself and a long one behind a
pointer, as the crate's ``helpers::text`` does. Text goes in as ``str`` or
``bytes`` everywhere else in these bindings, so a caller rarely needs one; the
crate's own surface is written in terms of it, so it is here whole.
"""

import enum

from typing import Optional, Union

from .. import ffi
from ..errors import InvalidError
from ..ffi import library

INLINE: int = library.soyokaze_text_inline()
"""How many octets fit inside a :class:`Text` before it allocates."""

class Text:
    """A string held inline when it is short and behind a pointer when it is not."""

    handle: Optional[int]

    def __init__(self, handle: Optional[int] = None) -> None:
        """An empty text, or one wrapping a handle the library handed back."""
        self.handle = handle if handle is not None else library.soyokaze_text_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_text_free(self.handle)
            self.handle = None

    @classmethod
    def from_str(cls, text: Union[str, bytes]) -> "Text":
        """Copies a string, raising :class:`InvalidError` when it is not UTF-8."""
        encoded = ffi.Library.encoded(text)
        handle = library.soyokaze_text_from_utf8(encoded, len(encoded))
        if not handle:
            raise InvalidError("the octets are not UTF-8")
        return cls(handle)

    @classmethod
    def from_string(cls, text: Union[str, bytes]) -> "Text":
        """Takes ownership of a string. The same as :meth:`from_str` here."""
        return cls.from_str(text)

    @classmethod
    def from_utf8_lossy(cls, octets: Union[str, bytes]) -> "Text":
        """Copies octets, replacing whatever is not UTF-8."""
        encoded = ffi.Library.encoded(octets)
        return cls(library.soyokaze_text_from_utf8_lossy(encoded, len(encoded)))

    @classmethod
    def from_ascii_lowercase(cls, octets: Union[str, bytes]) -> "Text":
        """As :meth:`from_utf8_lossy`, with the ASCII letters lowercased."""
        encoded = ffi.Library.encoded(octets)
        return cls(library.soyokaze_text_from_ascii_lowercase(encoded, len(encoded)))

    def as_str(self) -> str:
        """The octets as text."""
        return library.soyokaze_text_bytes(self.handle).text() or ""

    def as_bytes(self) -> bytes:
        """The octets."""
        return library.soyokaze_text_bytes(self.handle).bytes() or b""

    def len(self) -> int:
        """How many octets there are."""
        return int(library.soyokaze_text_len(self.handle))

    def is_empty(self) -> bool:
        """Whether there are no octets at all."""
        return bool(library.soyokaze_text_is_empty(self.handle))

    def is_inline(self) -> bool:
        """Whether the octets sit inside the handle rather than behind a pointer."""
        return bool(library.soyokaze_text_is_inline(self.handle))

    def make_ascii_lowercase(self) -> None:
        """Lowercases the ASCII octets in place."""
        library.soyokaze_text_make_ascii_lowercase(self.handle)

    def into_string(self) -> str:
        """The octets as text, releasing the handle as they are read."""
        return self.into_bytes().decode()

    def into_bytes(self) -> bytes:
        """The octets, releasing the handle as they are read."""
        handle, self.handle = self.handle, None
        return library.soyokaze_text_into_bytes(handle).take()

    def __len__(self) -> int:
        return self.len()

    def __str__(self) -> str:
        return self.as_str()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Text):
            return bool(library.soyokaze_text_equals(self.handle, other.handle))
        if isinstance(other, (str, bytes)):
            return self.as_bytes() == ffi.Library.encoded(other)
        return NotImplemented

    def __lt__(self, other: "Text") -> bool:
        return bool(library.soyokaze_text_compare(self.handle, other.handle) < 0)

    def __hash__(self) -> int:
        return hash(self.as_bytes())

    def __repr__(self) -> str:
        return f"Text({self.as_str()!r})"

class Token(enum.IntEnum):
    """An enumeration whose members are numbered for the C ABI and written
    as text on the wire: :class:`Method <soyokaze.types.Method>`,
    :class:`Version <soyokaze.types.Version>`,
    :class:`Compression <soyokaze.codecs.compression.Compression>` and
    :class:`SameSite <soyokaze.cookies.SameSite>`.

    A member equals the text it is written as (:meth:`as_str`), exactly as
    written — ``Method.GET == "GET"``, ``Version.V1_1 == "HTTP/1.1"`` — and
    hashes as that text, so a member and its text find each other in a set or
    a dictionary. It no longer equals its number: equality has to agree with
    the hash, and a member cannot hash as its text and its number at once.
    The number is still what ``int()`` gives and what the C ABI is passed.
    Reading text that may be cased differently is what ``parse`` is for.
    """

    def as_str(self) -> str:
        """How the member is written out."""
        raise NotImplementedError(f"{type(self).__name__} must say how its members are written")

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return self.as_str() == other
        if isinstance(other, Token):
            return type(self) is type(other) and int(self) == int(other)
        if isinstance(other, int):
            # Not its number: see the class's own documentation.
            return False
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        equal = self.__eq__(other)
        return equal if equal is NotImplemented else not equal

    def __hash__(self) -> int:
        return hash(self.as_str())

    def __str__(self) -> str:
        return self.as_str()
