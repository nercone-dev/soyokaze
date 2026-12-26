"""QPACK, the HTTP/3 field compression format.

Fields cross the same way they do for HPACK, and the extra moving part is
QPACK's two instruction streams: what an :class:`Encoder` emits rides the
encoder stream to the peer's decoder, and what a :class:`Decoder` emits rides
back. Both cross either as raw octets, exactly as they travel, or one
:class:`EncoderInstruction` or :class:`DecoderInstruction` at a time.

QPACK numbers its :class:`StaticTable` from zero, which is the only way it
differs from HPACK here.
"""

import ctypes
import enum
import sys

from typing import Any, Callable, ClassVar, Iterable, List, Optional, Sequence, Tuple, Union

from .. import ffi
from ..errors import Error, InvalidError, ProtocolError
from ..ffi import library
from ..runtime import Serialized
from .fields import Fields, HeaderField, StaticIndex

class StaticTable:
    """The fixed table both ends already agree on."""

    BASE: ClassVar[int] = library.soyokaze_qpack_static_base()
    """The lowest index the table is numbered from."""

    COUNT: ClassVar[int] = library.soyokaze_qpack_static_count()
    """How many entries the table holds."""

    @classmethod
    def entries(cls) -> List[Optional[HeaderField]]:
        """Every entry, in wire order."""
        return [cls.get(index) for index in range(cls.BASE, cls.BASE + cls.COUNT)]

    @classmethod
    def get(cls, index: int) -> Optional[HeaderField]:
        """The entry at ``index``, or ``None`` past the end."""
        name = library.soyokaze_qpack_static_name(index).text()
        if name is None:
            return None
        return HeaderField(name, library.soyokaze_qpack_static_value(index).bytes() or b"")

    @classmethod
    def index(cls) -> StaticIndex:
        """The reverse index over the table."""
        return StaticIndex(library.soyokaze_qpack_static_index())

    @classmethod
    def find(cls, field: HeaderField) -> Optional[Tuple[int, bool]]:
        """Looks a field up, returning ``(index, exact)`` or ``None``."""
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact = ctypes.c_uint64(), ctypes.c_bool()
        if not library.soyokaze_qpack_static_find(name, len(name), value, len(value), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return out.value, exact.value

class DynamicTable(Serialized):
    """The table an encoder and a decoder build up as they go.

    Indices are absolute — counted against how many entries have ever been
    inserted — unless a method says otherwise. Borrowed from the encoder or
    decoder that owns it, and valid only until that handle is used again.
    """

    DEFAULT_CAPACITY: ClassVar[int] = library.soyokaze_qpack_default_capacity()
    """The capacity a table starts at: none, until the peer allows one."""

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
        return library.soyokaze_qpack_table_size(self.handle)

    def capacity(self) -> int:
        """What the table is currently sized to."""
        return library.soyokaze_qpack_table_capacity(self.handle)

    def len(self) -> int:
        """How many entries the table holds."""
        return library.soyokaze_qpack_table_len(self.handle)

    def is_empty(self) -> bool:
        """Whether the table holds nothing."""
        return library.soyokaze_qpack_table_is_empty(self.handle)

    def inserted_count(self) -> int:
        """How many entries have ever been inserted."""
        return library.soyokaze_qpack_table_inserted_count(self.handle)

    def get(self, absolute_index: int) -> Optional[HeaderField]:
        """The entry at ``absolute_index``, or ``None``."""
        name = library.soyokaze_qpack_table_name(self.handle, absolute_index).text()
        if name is None:
            return None
        return HeaderField(name, library.soyokaze_qpack_table_value(self.handle, absolute_index).bytes() or b"")

    def fits(self, field: HeaderField) -> bool:
        """Whether the field would fit in the table as it is sized now."""
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        return library.soyokaze_qpack_table_fits(self.handle, name, len(name), value, len(value))

    def relative(self, index: int) -> Optional[int]:
        """The relative index an absolute one is written as, or ``None``."""
        relative = library.soyokaze_qpack_table_relative(self.handle, index)
        return None if relative < 0 else relative

    def indexed(self, base: int, index: int) -> Optional[int]:
        """The absolute index a block's indexed reference names, or ``None``."""
        absolute = library.soyokaze_qpack_table_indexed(self.handle, base, index)
        return None if absolute < 0 else absolute

    def post_base(self, base: int, index: int) -> Optional[int]:
        """The absolute index a block's post-base reference names, or ``None``."""
        absolute = library.soyokaze_qpack_table_post_base(self.handle, base, index)
        return None if absolute < 0 else absolute

    def find(self, field: HeaderField) -> Optional[Tuple[int, bool]]:
        """Looks a field up, returning ``(absolute_index, exact)`` or ``None``."""
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact = ctypes.c_uint64(), ctypes.c_bool()
        if not library.soyokaze_qpack_table_find(self.handle, name, len(name), value, len(value), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return out.value, exact.value

    def probe(self, field: HeaderField, below: int) -> Tuple[Optional[Tuple[int, bool]], bool]:
        """Looks a field up among the entries below ``below``.

        Returns ``(matched, blocked)``, where ``matched`` is
        ``(absolute_index, exact)`` or ``None``, and ``blocked`` says whether an
        entry at or above ``below`` would have matched.
        """
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        out, exact, blocked = ctypes.c_uint64(), ctypes.c_bool(), ctypes.c_bool()
        found = library.soyokaze_qpack_table_probe(self.handle, name, len(name), value, len(value), below, ctypes.byref(out), ctypes.byref(exact), ctypes.byref(blocked))
        return ((out.value, exact.value) if found else None), blocked.value

    def __len__(self) -> int:
        return self.len()

class Prefix:
    """The prefix a field section opens with."""

    @classmethod
    def max_entries(cls, max_capacity: int) -> int:
        """The most entries a table of this capacity could ever hold."""
        return library.soyokaze_qpack_prefix_max_entries(max_capacity)

    @classmethod
    def relative(cls, base: int, absolute: int) -> int:
        """The index a field block names an absolute entry by."""
        return library.soyokaze_qpack_prefix_relative(base, absolute)

    @classmethod
    def encode_insert_count(cls, required: int, max_capacity: int) -> int:
        """Encodes the required insert count that leads a field block."""
        return library.soyokaze_qpack_prefix_encode_insert_count(required, max_capacity)

    @classmethod
    def decode_insert_count(cls, encoded: int, inserted: int, max_capacity: int) -> int:
        """Recovers the required insert count from its wrapped form."""
        out = ctypes.c_uint64()
        if not library.soyokaze_qpack_prefix_decode_insert_count(encoded, inserted, max_capacity, ctypes.byref(out)):
            raise InvalidError("the insert count could not have been produced by an encoder")
        return out.value

class EncoderInstructionKind(enum.IntEnum):
    """Which instruction an encoder-stream instruction is."""

    SET_DYNAMIC_TABLE_CAPACITY = 0
    INSERT_WITH_NAME_REFERENCE = 1
    INSERT_WITH_LITERAL_NAME = 2
    DUPLICATE = 3

class EncoderInstruction:
    """An instruction the encoder sends on its unidirectional stream."""

    handle: Optional[int]

    def __init__(self, handle: Optional[int]) -> None:
        self.handle = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_qpack_encoder_instruction_free(self.handle)
            self.handle = None

    @classmethod
    def SetDynamicTableCapacity(cls, capacity: int) -> "EncoderInstruction":
        """Resize the dynamic table, within what the decoder advertised."""
        return cls(library.soyokaze_qpack_encoder_instruction_set_capacity(capacity))

    @classmethod
    def InsertWithNameReference(cls, from_static: bool, name_index: int, value: Union[str, bytes]) -> "EncoderInstruction":
        """Insert a field whose name is taken from an existing entry."""
        value = ffi.Library.encoded(value)
        return cls(library.soyokaze_qpack_encoder_instruction_insert_with_name_reference(from_static, name_index, value, len(value)))

    @classmethod
    def InsertWithLiteralName(cls, name: Union[str, bytes], value: Union[str, bytes]) -> "EncoderInstruction":
        """Insert a field, spelling out both name and value."""
        name, value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        return cls(library.soyokaze_qpack_encoder_instruction_insert_with_literal_name(name, len(name), value, len(value)))

    @classmethod
    def Duplicate(cls, index: int) -> "EncoderInstruction":
        """Re-insert an existing entry, so it survives eviction of the original."""
        return cls(library.soyokaze_qpack_encoder_instruction_duplicate(index))

    @classmethod
    def decode(cls, data: Union[str, bytes]) -> Tuple[int, "EncoderInstruction"]:
        """Decodes one instruction off the encoder stream, returning ``(read, instruction)``."""
        data = ffi.Library.encoded(data)
        out, read, error = ctypes.c_void_p(), ctypes.c_size_t(), Error.out()
        Error.raise_for(library.soyokaze_qpack_encoder_instruction_decode(data, len(data), ctypes.byref(out), ctypes.byref(read), ctypes.byref(error)), error)
        return read.value, cls(out.value)

    def kind(self) -> EncoderInstructionKind:
        """Which instruction this is."""
        return EncoderInstructionKind(library.soyokaze_qpack_encoder_instruction_kind(self.handle))

    def capacity(self) -> int:
        """The capacity a ``SetDynamicTableCapacity`` asks for."""
        return library.soyokaze_qpack_encoder_instruction_capacity(self.handle)

    def from_static(self) -> bool:
        """Whether an ``InsertWithNameReference`` addresses the static table."""
        return library.soyokaze_qpack_encoder_instruction_from_static(self.handle)

    def index(self) -> int:
        """The entry an ``InsertWithNameReference`` or a ``Duplicate`` names."""
        return library.soyokaze_qpack_encoder_instruction_index(self.handle)

    def name(self) -> Optional[bytes]:
        """The name an ``InsertWithLiteralName`` spells out."""
        return library.soyokaze_qpack_encoder_instruction_name(self.handle).bytes()

    def value(self) -> Optional[bytes]:
        """The value an insertion spells out."""
        return library.soyokaze_qpack_encoder_instruction_value(self.handle).bytes()

    def encode(self) -> bytes:
        """The instruction as it travels the encoder stream."""
        return library.soyokaze_qpack_encoder_instruction_encode(self.handle).take()

    def release(self) -> Optional[int]:
        """Hands the handle over to a call that consumes it."""
        handle, self.handle = self.handle, None
        return handle

    def __repr__(self) -> str:
        return f"EncoderInstruction({self.kind().name})"

class DecoderInstructionKind(enum.IntEnum):
    """Which instruction a decoder-stream instruction is."""

    SECTION_ACKNOWLEDGMENT = 0
    STREAM_CANCELLATION = 1
    INSERT_COUNT_INCREMENT = 2

class DecoderInstruction:
    """An instruction the decoder sends back on its unidirectional stream."""

    handle: Optional[int]

    def __init__(self, handle: Optional[int]) -> None:
        self.handle = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_qpack_decoder_instruction_free(self.handle)
            self.handle = None

    @classmethod
    def SectionAcknowledgment(cls, stream_id: int) -> "DecoderInstruction":
        """A field section on this stream was decoded."""
        return cls(library.soyokaze_qpack_decoder_instruction_section_acknowledgment(stream_id))

    @classmethod
    def StreamCancellation(cls, stream_id: int) -> "DecoderInstruction":
        """This stream was abandoned, so its sections will never be acknowledged."""
        return cls(library.soyokaze_qpack_decoder_instruction_stream_cancellation(stream_id))

    @classmethod
    def InsertCountIncrement(cls, increment: int) -> "DecoderInstruction":
        """This many further insertions have been taken in."""
        return cls(library.soyokaze_qpack_decoder_instruction_insert_count_increment(increment))

    @classmethod
    def decode(cls, data: Union[str, bytes]) -> Tuple[int, "DecoderInstruction"]:
        """Decodes one instruction off the decoder stream, returning ``(read, instruction)``."""
        data = ffi.Library.encoded(data)
        out, read, error = ctypes.c_void_p(), ctypes.c_size_t(), Error.out()
        Error.raise_for(library.soyokaze_qpack_decoder_instruction_decode(data, len(data), ctypes.byref(out), ctypes.byref(read), ctypes.byref(error)), error)
        return read.value, cls(out.value)

    def kind(self) -> DecoderInstructionKind:
        """Which instruction this is."""
        return DecoderInstructionKind(library.soyokaze_qpack_decoder_instruction_kind(self.handle))

    def stream_id(self) -> int:
        """The stream an acknowledgment or a cancellation names."""
        return library.soyokaze_qpack_decoder_instruction_stream_id(self.handle)

    def increment(self) -> int:
        """How many entries an ``InsertCountIncrement`` reports."""
        return library.soyokaze_qpack_decoder_instruction_increment(self.handle)

    def encode(self) -> bytes:
        """The instruction as it travels the decoder stream."""
        return library.soyokaze_qpack_decoder_instruction_encode(self.handle).take()

    def release(self) -> Optional[int]:
        """Hands the handle over to a call that consumes it."""
        handle, self.handle = self.handle, None
        return handle

    def __repr__(self) -> str:
        return f"DecoderInstruction({self.kind().name})"

class Instructions:
    """Handing a list of instruction handles to a call that consumes them all."""

    @classmethod
    def queue(cls, call: Callable[[Optional[int], Any, int], bool], owner: Optional[int], instructions: Sequence[Union["EncoderInstruction", "DecoderInstruction"]]) -> None:
        """Makes ``call`` with ``owner`` and every instruction's handle, consuming them.

        Every instruction is checked before any is handed over, and the
        handles are let go only once the library has taken them: an
        instruction already consumed, or one listed twice, would otherwise be
        freed twice. A refused call leaves every instruction with its owner.
        """
        handles = [instruction.handle for instruction in instructions]
        if not all(handles):
            raise InvalidError("an instruction was already consumed")
        if len(set(handles)) != len(handles):
            raise InvalidError("an instruction was listed twice")

        array = (ctypes.c_void_p * len(handles))(*handles)
        if not call(owner, array, len(handles)):
            raise InvalidError("the instructions were refused")

        for instruction in instructions:
            instruction.release()

class Encoder(Serialized):
    """A QPACK encoder with its dynamic table and instruction stream."""

    DEFAULT_CAPACITY_LIMIT: ClassVar[int] = library.soyokaze_qpack_default_capacity_limit()
    """The capacity the encoder bounds itself to unless told otherwise."""

    DEFAULT_MAX_OUTSTANDING_SECTIONS: ClassVar[int] = library.soyokaze_qpack_default_max_outstanding_sections()
    """How many unacknowledged sections are allowed unless told otherwise."""

    DEFAULT_MAX_INSTRUCTION_SIZE: ClassVar[int] = library.soyokaze_qpack_default_max_instruction_size()
    """How large one buffered instruction may grow unless told otherwise."""

    DEFAULT_IDLE_CAPACITY: ClassVar[int] = library.soyokaze_qpack_default_idle_capacity()
    """How much of a drained stream buffer is kept for reuse."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_qpack_encoder_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_qpack_encoder_free(self.handle)
            self.handle = None

    def set_max_capacity(self, max_capacity: int) -> bytes:
        """Records the peer's ``SETTINGS_QPACK_MAX_TABLE_CAPACITY``.

        Returns the instruction octets announcing the new capacity — send them
        down the encoder stream — or empty octets when it did not change.
        """
        instructions = ffi.Buffer()
        if not library.soyokaze_qpack_encoder_set_max_capacity(self.handle, max_capacity, ctypes.byref(instructions)):
            raise InvalidError("the capacity was refused")
        return instructions.take()

    def set_capacity_limit(self, capacity_limit: int) -> bytes:
        """Bounds the capacity the encoder keeps, whatever the peer permits.

        Returns the instruction octets announcing a shrunk capacity, or empty
        octets when it did not change.
        """
        instructions = ffi.Buffer()
        if not library.soyokaze_qpack_encoder_set_capacity_limit(self.handle, capacity_limit, ctypes.byref(instructions)):
            raise InvalidError("the capacity limit was refused")
        return instructions.take()

    def set_max_outstanding_sections(self, max_sections: int) -> None:
        """Caps how many unacknowledged sections the encoder tracks."""
        library.soyokaze_qpack_encoder_set_max_outstanding_sections(self.handle, max_sections)

    def set_max_instruction_size(self, max_size: int) -> None:
        """Caps how large a single buffered instruction may grow."""
        library.soyokaze_qpack_encoder_set_max_instruction_size(self.handle, max_size)

    def set_idle_capacity(self, idle_capacity: int) -> None:
        """Caps how much of a drained stream buffer is kept for reuse."""
        library.soyokaze_qpack_encoder_set_idle_capacity(self.handle, idle_capacity)

    def capacity_limit(self) -> int:
        """What the encoder bounds its own table to."""
        return library.soyokaze_qpack_encoder_capacity_limit(self.handle)

    def max_capacity(self) -> int:
        """The peer's advertised table capacity, as last recorded."""
        return library.soyokaze_qpack_encoder_max_capacity(self.handle)

    def outstanding(self) -> int:
        """How many field sections are still unacknowledged."""
        return library.soyokaze_qpack_encoder_outstanding(self.handle)

    def known_received_count(self) -> int:
        """How many insertions the peer's decoder is known to have taken in."""
        return library.soyokaze_qpack_encoder_known_received_count(self.handle)

    def dynamic_table(self) -> DynamicTable:
        """The encoder's dynamic table."""
        return DynamicTable(library.soyokaze_qpack_encoder_table(self.handle), self)

    def reference(self, field: HeaderField) -> Optional[Tuple[bool, int, bool]]:
        """What the encoder would reference a field by, across both tables.

        Returns ``(from_static, index, exact)`` or ``None``.
        """
        name, value = ffi.Library.encoded(field.name), ffi.Library.encoded(field.value)
        from_static, out, exact = ctypes.c_bool(), ctypes.c_uint64(), ctypes.c_bool()
        if not library.soyokaze_qpack_encoder_reference(self.handle, name, len(name), value, len(value), ctypes.byref(from_static), ctypes.byref(out), ctypes.byref(exact)):
            return None
        return from_static.value, out.value, exact.value

    def queue(self, instructions: Sequence[EncoderInstruction]) -> None:
        """Queues instructions onto the encoder stream, consuming them."""
        Instructions.queue(library.soyokaze_qpack_encoder_queue, self.handle, instructions)

    def encoder_stream(self) -> Optional[bytes]:
        """What the encoder has waiting on its stream."""
        return library.soyokaze_qpack_encoder_stream(self.handle).bytes()

    def take_encoder_stream(self) -> bytes:
        """Takes what the encoder has waiting on its stream."""
        return library.soyokaze_qpack_encoder_take_stream(self.handle).take()

    def encode(self, stream_id: int, headers: Iterable[HeaderField]) -> Tuple[bytes, bytes]:
        """Encodes one field section for ``stream_id``.

        Returns ``(block, instructions)``: the block for the request stream,
        and whatever instruction octets the encoding produced for the encoder
        stream. The crate's ``encode`` returns the block alone and leaves
        the instructions queued for ``take_encoder_stream``; the C ABI takes
        them off the queue in the same call, so they come back here. A field
        that is not :meth:`indexable <HeaderField.indexable>` goes out as a
        literal with the N bit (RFC 9204 §4.5.4), so a section from
        :meth:`Decoder.decode` is forwarded the way it arrived.
        """
        handle = Fields.handle(headers)
        block, instructions = ffi.Buffer(), ffi.Buffer()
        try:
            if not library.soyokaze_qpack_encode_fields(self.handle, stream_id, handle, ctypes.byref(block), ctypes.byref(instructions)):
                raise InvalidError("the fields were refused")
        finally:
            library.soyokaze_fields_free(handle)
        return block.take(), instructions.take()

    def on_decoder_instructions(self, data: Union[str, bytes]) -> None:
        """Feeds the encoder what arrived on the decoder stream."""
        error = Error.out()
        data = ffi.Library.encoded(data)
        Error.raise_for(library.soyokaze_qpack_encoder_on_decoder_instructions(self.handle, data, len(data), ctypes.byref(error)), error)

    def on_decoder_instruction(self, instruction: DecoderInstruction) -> None:
        """Takes in one decoder-stream instruction, consuming it.

        Raises ProtocolError when the instruction breaks RFC 9204 §4.4 (an
        acknowledgment with nothing outstanding, or an increment of zero or past
        the insertions made), which is a QPACK_DECODER_STREAM_ERROR.
        """
        if not library.soyokaze_qpack_encoder_on_decoder_instruction(self.handle, instruction.release()):
            raise ProtocolError("the decoder-stream instruction was refused")

    def cancel(self, stream_id: int) -> None:
        """Forgets the outstanding sections of a stream that was reset."""
        library.soyokaze_qpack_encoder_cancel(self.handle, stream_id)

class Decoder(Serialized):
    """A QPACK decoder with its dynamic table and instruction stream."""

    DEFAULT_MAX_CAPACITY: ClassVar[int] = library.soyokaze_qpack_default_max_capacity()
    """The table capacity the decoder advertises unless told otherwise."""

    DEFAULT_MAX_DECODED_SIZE: ClassVar[int] = library.soyokaze_qpack_default_max_decoded_size()
    """How large one decoded section may grow unless told otherwise."""

    DEFAULT_MAX_INSTRUCTION_SIZE: ClassVar[int] = library.soyokaze_qpack_default_max_instruction_size()
    """How large one buffered instruction may grow unless told otherwise."""

    DEFAULT_MAX_BLOCKED_STREAMS: ClassVar[int] = library.soyokaze_qpack_default_max_blocked_streams()
    """How many streams may block on the encoder stream unless told otherwise."""

    DEFAULT_IDLE_CAPACITY: ClassVar[int] = library.soyokaze_qpack_default_idle_capacity()
    """How much of a drained stream buffer is kept for reuse."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_qpack_decoder_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_qpack_decoder_free(self.handle)
            self.handle = None

    def set_max_decoded_size(self, max_size: int) -> None:
        """Caps how large one decoded section may grow."""
        library.soyokaze_qpack_decoder_set_max_decoded_size(self.handle, max_size)

    def set_max_capacity(self, max_capacity: int) -> None:
        """Records this side's advertised ``SETTINGS_QPACK_MAX_TABLE_CAPACITY``."""
        library.soyokaze_qpack_decoder_set_max_capacity(self.handle, max_capacity)

    def set_max_instruction_size(self, max_size: int) -> None:
        """Caps how large a single buffered instruction may grow."""
        library.soyokaze_qpack_decoder_set_max_instruction_size(self.handle, max_size)

    def set_max_blocked_streams(self, max_streams: int) -> None:
        """Caps how many streams may wait QPACK-blocked at once."""
        library.soyokaze_qpack_decoder_set_max_blocked_streams(self.handle, max_streams)

    def set_idle_capacity(self, idle_capacity: int) -> None:
        """Caps how much of a drained stream buffer is kept for reuse."""
        library.soyokaze_qpack_decoder_set_idle_capacity(self.handle, idle_capacity)

    def blocked(self) -> int:
        """How many streams are waiting on insertions that have not arrived."""
        return library.soyokaze_qpack_decoder_blocked(self.handle)

    def unblocked(self) -> List[int]:
        """Which streams the last insertions unblocked."""
        octets = library.soyokaze_qpack_decoder_unblocked(self.handle).take()
        return [int.from_bytes(octets[at:at + 8], sys.byteorder) for at in range(0, len(octets), 8)]

    def cancel(self, stream_id: int) -> None:
        """Forgets a stream that was abandoned before its blocks arrived."""
        library.soyokaze_qpack_decoder_cancel(self.handle, stream_id)

    def dynamic_table(self) -> DynamicTable:
        """The decoder's dynamic table."""
        return DynamicTable(library.soyokaze_qpack_decoder_table(self.handle), self)

    def resolve(self, from_static: bool, base: int, index: int) -> HeaderField:
        """The field a block's reference names, across both tables.

        Raises :class:`ProtocolError` when the reference addresses nothing —
        the crate's ``Error::IndexOutOfRange``. The crate's ``resolve`` also
        takes the block's Required Insert Count as ``required``; the C ABI
        resolves a reference made outside any block (``required`` of
        ``u64::MAX``), so there is no such argument here.
        """
        name, value = ffi.Buffer(), ffi.Buffer()
        if not library.soyokaze_qpack_decoder_resolve(self.handle, from_static, base, index, ctypes.byref(name), ctypes.byref(value)):
            raise ProtocolError(f"qpack: index {index} is out of range")
        return HeaderField(name.take().decode(), value.take())

    def resolve_name(self, from_static: bool, base: int, index: int) -> str:
        """The name a block's reference names, across both tables.

        Raises :class:`ProtocolError` when the reference addresses nothing,
        as :meth:`resolve` does.
        """
        name = library.soyokaze_qpack_decoder_resolve_name(self.handle, from_static, base, index).taken()
        if name is None:
            raise ProtocolError(f"qpack: index {index} is out of range")
        return name.decode()

    def queue(self, instructions: Sequence[DecoderInstruction]) -> None:
        """Queues instructions onto the decoder stream, consuming them."""
        Instructions.queue(library.soyokaze_qpack_decoder_queue, self.handle, instructions)

    def decoder_stream(self) -> Optional[bytes]:
        """What the decoder has waiting on its stream."""
        return library.soyokaze_qpack_decoder_stream(self.handle).bytes()

    def take_decoder_stream(self) -> bytes:
        """Takes what the decoder has waiting on its stream."""
        return library.soyokaze_qpack_decoder_take_stream(self.handle).take()

    def on_encoder_instructions(self, data: Union[str, bytes]) -> bytes:
        """Feeds the decoder what arrived on the encoder stream.

        Returns whatever answer the instructions call for — octets for the
        decoder stream — or empty octets when nothing needs saying.
        """
        instructions = ffi.Buffer()
        error = Error.out()
        data = ffi.Library.encoded(data)
        Error.raise_for(library.soyokaze_qpack_decoder_on_encoder_instructions(self.handle, data, len(data), ctypes.byref(instructions), ctypes.byref(error)), error)
        return instructions.take()

    def on_encoder_instruction(self, instruction: EncoderInstruction) -> Optional["DecoderInstruction"]:
        """Takes in one encoder-stream instruction, consuming it.

        Returns what the decoder owes back, or ``None`` when it owes nothing.
        """
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_qpack_decoder_on_encoder_instruction(self.handle, instruction.release(), ctypes.byref(out), ctypes.byref(error)), error)
        return DecoderInstruction(out.value) if out.value else None

    def decode(self, stream_id: int, block: Union[str, bytes]) -> Tuple[List[HeaderField], bytes]:
        """Decodes one block that arrived on ``stream_id``.

        Returns ``(fields, instructions)``: the fields decoded, each marked
        ``never_indexed`` when it arrived with the N bit, and the
        acknowledgement octets for the decoder stream — empty when nothing
        needs saying, where the crate returns ``None`` for its
        ``Option<DecoderInstruction>``. A block that depends on insertions
        that have not arrived raises :class:`ProtocolError`, as every QPACK
        error does once it reaches the crate's ``Error``.
        """
        out = ctypes.c_void_p()
        instructions = ffi.Buffer()
        error = Error.out()
        block = ffi.Library.encoded(block)
        Error.raise_for(library.soyokaze_qpack_decode(self.handle, stream_id, block, len(block), ctypes.byref(out), ctypes.byref(instructions), ctypes.byref(error)), error)
        return Fields.taken(out), instructions.take()
