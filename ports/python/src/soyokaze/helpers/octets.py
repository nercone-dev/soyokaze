"""The compact byte string the crate holds field values in.

:class:`Octets` stores a short run of octets inside itself and a long one
behind a pointer, as the crate's ``helpers::octets`` does, and holds any
octets at all, exactly as given. Values go in as ``str`` or ``bytes``
everywhere else in these bindings, so a caller rarely needs one; the crate's
own surface is written in terms of it, so it is here whole.
"""

from typing import Optional, Union

from .. import ffi
from ..ffi import library

INLINE: int = library.soyokaze_octets_inline()
"""How many octets fit inside an :class:`Octets` before it allocates."""

class Octets:
    """Octets held inline when they are few and behind a pointer when they are not."""

    handle: Optional[int]

    def __init__(self, handle: Optional[int] = None) -> None:
        """No octets, or a wrapper around a handle the library handed back."""
        self.handle = handle if handle is not None else library.soyokaze_octets_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_octets_free(self.handle)
            self.handle = None

    @classmethod
    def from_slice(cls, octets: Union[str, bytes]) -> "Octets":
        """Copies octets as they are; a ``str`` is taken as its UTF-8 octets."""
        encoded = ffi.Library.encoded(octets)
        return cls(library.soyokaze_octets_from_slice(encoded, len(encoded)))

    @classmethod
    def from_vec(cls, octets: Union[str, bytes]) -> "Octets":
        """Takes ownership of octets. The same as :meth:`from_slice` here."""
        return cls.from_slice(octets)

    def as_bytes(self) -> bytes:
        """The octets, exactly as held."""
        return library.soyokaze_octets_bytes(self.handle).bytes() or b""

    def to_str(self) -> Optional[str]:
        """The octets as text, or ``None`` when they are not UTF-8.

        Nothing is replaced: octets that are not UTF-8 have no ``str`` form.
        """
        return library.soyokaze_octets_to_str(self.handle).text()

    def len(self) -> int:
        """How many octets there are."""
        return int(library.soyokaze_octets_len(self.handle))

    def is_empty(self) -> bool:
        """Whether there are no octets at all."""
        return bool(library.soyokaze_octets_is_empty(self.handle))

    def is_inline(self) -> bool:
        """Whether the octets sit inside the handle rather than behind a pointer."""
        return bool(library.soyokaze_octets_is_inline(self.handle))

    def make_ascii_lowercase(self) -> None:
        """Lowercases the ASCII letters in place, leaving every other octet alone."""
        library.soyokaze_octets_make_ascii_lowercase(self.handle)

    def into_vec(self) -> bytes:
        """The octets, releasing the handle as they are read."""
        handle, self.handle = self.handle, None
        return library.soyokaze_octets_into_vec(handle).take()

    def __len__(self) -> int:
        return self.len()

    def __bytes__(self) -> bytes:
        return self.as_bytes()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Octets):
            return bool(library.soyokaze_octets_equals(self.handle, other.handle))
        if isinstance(other, (str, bytes)):
            return self.as_bytes() == ffi.Library.encoded(other)
        return NotImplemented

    def __lt__(self, other: "Octets") -> bool:
        return bool(library.soyokaze_octets_compare(self.handle, other.handle) < 0)

    def __hash__(self) -> int:
        return hash(self.as_bytes())

    def __repr__(self) -> str:
        return f"Octets({self.as_bytes()!r})"
