"""HPACK, the HTTP/2 field compression format.

An :class:`Encoder` and a :class:`Decoder` are stateful — each keeps a
:class:`DynamicTable` — so one of each serves one connection's lifetime, blocks
fed in the order they travel. Fields cross as lists of
:class:`HeaderField <.fields.HeaderField>`, the shared vocabulary in
:mod:`.fields`.

HPACK numbers its :class:`StaticTable` from one, which is the only way it
differs from QPACK here.
"""

import ctypes

from typing import ClassVar, Iterable, List, Optional, Tuple, Union

from .. import ffi
from ..errors import Error, InvalidError, ProtocolError
from ..ffi import library
from ..runtime import Serialized
from .fields import Fields, HeaderField, StaticIndex

class StaticTable:
    """The fixed table both ends already agree on."""

    BASE: ClassVar[int] = library.soyokaze_hpack_static_base()
    """The lowest index the table is numbered from."""

    COUNT: ClassVar[int] = library.soyokaze_hpack_static_count()
    """How many entries the table holds."""

    @classmethod
    def entries(cls) -> List[Optional[HeaderField]]:
        """Every entry, in wire order."""
        return [cls.get(index) for index in range(cls.BASE, cls.BASE + cls.COUNT)]

    @classmethod
    def get(cls, index: int) -> Optional[HeaderField]:
        """The entry at ``index``, or ``None`` past the end."""
        name = library.soyokaze_hpack_static_name(index).text()
        if name is None:
            return None
        return HeaderField(name, library.soyokaze_hpack_static_value(index).bytes() or b"")

    @classmethod
    def index(cls) -> StaticIndex:
        """The reverse index over the table."""
        return StaticIndex(library.soyokaze_hpack_static_index())

    @classmethod
    def find(cls, field: HeaderField) -> Optional[Tuple[int, bool]]:
        """Looks a field up, returning ``(index, exact)`` or ``None``."""
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact = ctypes.c_size_t(), ctypes.c_bool()
        if not library.soyokaze_hpack_static_find(name, len(name), value, len(value), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return out.value, exact.value

class DynamicTable(Serialized):
    """The table an encoder and a decoder build up as they go.

    Borrowed from the encoder or decoder that owns it, and valid only until
    that handle is used again.
    """

    DEFAULT_CAPACITY: ClassVar[int] = library.soyokaze_hpack_default_capacity()
    """The capacity a table starts at."""

    handle: int

    def __init__(self, handle: int, owner: Optional[Serialized] = None) -> None:
        """A view of the table at ``handle``.

        ``owner`` is the encoder or decoder it is part of: kept, so the table
        is not freed under the view, and its lock taken, since its calls are
        what change the table.
        """
        self.handle = handle
        self.owner: Optional[Serialized] = owner
        if owner is not None:
            self.lock = owner.lock

    def size(self) -> int:
        """How many octets the entries add up to."""
        return int(library.soyokaze_hpack_table_size(self.handle))

    def capacity(self) -> int:
        """What the table is currently sized to."""
        return int(library.soyokaze_hpack_table_capacity(self.handle))

    def len(self) -> int:
        """How many entries the table holds."""
        return int(library.soyokaze_hpack_table_len(self.handle))

    def is_empty(self) -> bool:
        """Whether the table holds nothing."""
        return bool(library.soyokaze_hpack_table_is_empty(self.handle))

    def get(self, index: int) -> Optional[HeaderField]:
        """The entry at ``index``, counted from the most recent insertion."""
        name = library.soyokaze_hpack_table_name(self.handle, index).text()
        if name is None:
            return None
        return HeaderField(name, library.soyokaze_hpack_table_value(self.handle, index).bytes() or b"")

    def find(self, field: HeaderField) -> Optional[Tuple[int, bool]]:
        """Looks a field up, returning ``(index, exact)`` or ``None``."""
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact = ctypes.c_size_t(), ctypes.c_bool()
        if not library.soyokaze_hpack_table_find(self.handle, name, len(name), value, len(value), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return out.value, exact.value

    def __len__(self) -> int:
        return self.len()

class Encoder(Serialized):
    """An HPACK encoder with its dynamic table."""

    DEFAULT_CAPACITY_LIMIT: ClassVar[int] = library.soyokaze_hpack_default_capacity_limit()
    """The capacity the encoder bounds itself to unless told otherwise."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_hpack_encoder_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_hpack_encoder_free(self.handle)
            self.handle = None

    def set_max_capacity(self, max_capacity: int) -> None:
        """Records the peer's ``SETTINGS_HEADER_TABLE_SIZE``."""
        library.soyokaze_hpack_encoder_set_max_capacity(self.handle, max_capacity)

    def set_capacity_limit(self, capacity_limit: int) -> None:
        """Bounds the capacity the encoder keeps, whatever the peer permits."""
        library.soyokaze_hpack_encoder_set_capacity_limit(self.handle, capacity_limit)

    def capacity_limit(self) -> int:
        """What the encoder bounds its own table to."""
        return int(library.soyokaze_hpack_encoder_capacity_limit(self.handle))

    def max_capacity(self) -> int:
        """The peer's ``SETTINGS_HEADER_TABLE_SIZE``, as last recorded."""
        return int(library.soyokaze_hpack_encoder_max_capacity(self.handle))

    def dynamic_table(self) -> DynamicTable:
        """The encoder's dynamic table."""
        return DynamicTable(library.soyokaze_hpack_encoder_table(self.handle), self)

    def reference(self, field: HeaderField) -> Optional[Tuple[int, bool]]:
        """What the encoder would reference a field by, across both tables.

        Returns ``(index, exact)`` or ``None``.
        """
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact = ctypes.c_size_t(), ctypes.c_bool()
        if not library.soyokaze_hpack_encoder_reference(self.handle, name, len(name), value, len(value), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return out.value, exact.value

    def encode(self, headers: Iterable[HeaderField]) -> bytes:
        """Encodes one field section as a block.

        A field that is not :meth:`indexable <HeaderField.indexable>` — marked
        ``never_indexed``, or carrying a credential — goes out as a literal
        never indexed (RFC 7541 §6.2.3), so a section from
        :meth:`Decoder.decode` is forwarded the way it arrived.
        """
        handle = Fields.handle(headers)
        try:
            return library.soyokaze_hpack_encode_fields(self.handle, handle).take()
        finally:
            library.soyokaze_fields_free(handle)

    def encode_field(self, field: HeaderField) -> bytes:
        """Encodes one field onto the end of a block.

        The crate's ``encode_field`` appends to a buffer the caller passes;
        here the octets come back instead. The C ABI's
        ``soyokaze_hpack_encode_field`` takes only a name and a value, so a
        field marked ``never_indexed`` (and not already sensitive by name)
        is refused with :class:`InvalidError` rather than sent in a
        representation that lets it be indexed; :meth:`encode` carries the
        mark.
        """
        if field.never_indexed and not field.sensitive():
            raise InvalidError("a never-indexed field cannot be encoded on its own through the C ABI; use encode")
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        return library.soyokaze_hpack_encode_field(self.handle, name, len(name), value, len(value)).take()

class Decoder(Serialized):
    """An HPACK decoder with its dynamic table."""

    DEFAULT_MAX_DECODED_SIZE: ClassVar[int] = library.soyokaze_hpack_default_max_decoded_size()
    """How large one decoded section may grow unless told otherwise."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_hpack_decoder_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_hpack_decoder_free(self.handle)
            self.handle = None

    def set_max_decoded_size(self, max_size: int) -> None:
        """Caps how large one decoded section may grow."""
        library.soyokaze_hpack_decoder_set_max_decoded_size(self.handle, max_size)

    def set_max_capacity(self, max_capacity: int) -> None:
        """Records this side's advertised ``SETTINGS_HEADER_TABLE_SIZE``."""
        library.soyokaze_hpack_decoder_set_max_capacity(self.handle, max_capacity)

    def dynamic_table(self) -> DynamicTable:
        """The decoder's dynamic table."""
        return DynamicTable(library.soyokaze_hpack_decoder_table(self.handle), self)

    def resolve(self, index: int) -> HeaderField:
        """The field an index addresses, across both tables.

        Indices from 1 address the static table and continue past its end
        into the dynamic one. Raises :class:`ProtocolError` for zero, which
        addresses nothing, and for anything past the end of the dynamic
        table — the crate's ``Error::IndexOutOfRange``, which reaches the
        connection as ``Error::Protocol``.
        """
        name, value = ffi.Slice(), ffi.Slice()
        if not library.soyokaze_hpack_decoder_resolve(self.handle, index, ctypes.byref(name), ctypes.byref(value)):
            raise ProtocolError(f"hpack: index {index} is out of range")
        return HeaderField(name.text() or "", value.bytes() or b"")

    def decode(self, block: Union[str, bytes]) -> List[HeaderField]:
        """Decodes one block, each field marked ``never_indexed`` when it
        arrived as a literal never indexed (RFC 7541 §6.2.3)."""
        out = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(block)
        Error.raise_for(library.soyokaze_hpack_decode(self.handle, encoded, len(encoded), ctypes.byref(out), ctypes.byref(error)), error)
        return Fields.taken(out)
