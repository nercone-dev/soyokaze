"""What every HTTP version shares.

:class:`Buffer` is the read buffer a connection fills from its transport, and
:class:`Fields` is the pseudo-field vocabulary HTTP/2 and HTTP/3 turn a message
into and back. The read buffer is here because a caller resuming a connection
by hand has to hand back whatever was read past the end of the last message.
"""

import ctypes

from typing import ClassVar, Iterable, List, Optional, Tuple, Union

from .. import ffi
from ..errors import Error, ProtocolError
from ..ffi import library
from ..codecs.fields import Fields as FieldSection, HeaderField
from ..runtime import Serialized
from ..types import Message, Version

class Buffer(Serialized):
    """The read buffer a connection fills from its transport."""

    DEFAULT_CHUNK_SIZE: ClassVar[int] = library.soyokaze_read_buffer_default_chunk_size()
    """How many octets one read asks the transport for unless told otherwise."""

    CHUNK_RAMP: ClassVar[int] = library.soyokaze_read_buffer_chunk_ramp()
    """How many times the chunk size may double as a body keeps arriving."""

    handle: Optional[int]

    @classmethod
    def oversized(cls, capacity: int, len: int, idle_capacity: int) -> bool:
        """Whether a buffer of this shape is worth shrinking back."""
        return bool(library.soyokaze_read_buffer_oversized(capacity, len, idle_capacity))

    @classmethod
    def with_chunk_size(cls, chunk_size: int) -> "Buffer":
        """An empty buffer that asks the transport for ``chunk_size`` octets."""
        return cls(handle=library.soyokaze_read_buffer_with_chunk_size(chunk_size))

    def __init__(self, handle: Optional[int] = None) -> None:
        """An empty buffer, or a wrapper around an existing handle."""
        self.handle = handle if handle is not None else library.soyokaze_read_buffer_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_read_buffer_free(self.handle)
            self.handle = None

    def take_handle(self) -> Optional[int]:
        """Hands the native handle over to a consuming call."""
        handle, self.handle = self.handle, None
        return handle

    def chunk_size(self) -> int:
        """How many octets one read asks the transport for."""
        return int(library.soyokaze_read_buffer_chunk_size(self.handle))

    def set_chunk_size(self, chunk_size: int) -> None:
        """Sets how many octets one read asks the transport for."""
        library.soyokaze_read_buffer_set_chunk_size(self.handle, chunk_size)

    def len(self) -> int:
        """How many octets are waiting to be read out."""
        return int(library.soyokaze_read_buffer_len(self.handle))

    def is_empty(self) -> bool:
        """Whether nothing is waiting to be read out."""
        return bool(library.soyokaze_read_buffer_is_empty(self.handle))

    def eof(self) -> bool:
        """Whether the transport underneath has ended."""
        return bool(library.soyokaze_read_buffer_eof(self.handle))

    def capacity(self) -> int:
        """How many octets the buffer has room for without growing."""
        return int(library.soyokaze_read_buffer_capacity(self.handle))

    def as_slice(self) -> bytes:
        """What is waiting to be read out."""
        return library.soyokaze_read_buffer_bytes(self.handle).bytes() or b""

    def extend(self, data: Union[str, bytes]) -> None:
        """Adds octets, as a read from the transport would."""
        encoded = ffi.Library.encoded(data)
        library.soyokaze_read_buffer_extend(self.handle, encoded, len(encoded))

    def consume(self, count: int) -> None:
        """Drops the first ``count`` octets, which have been dealt with."""
        library.soyokaze_read_buffer_consume(self.handle, count)

    def take(self, count: int) -> bytes:
        """Takes the first ``count`` octets out."""
        return library.soyokaze_read_buffer_take(self.handle, count).take()

    def reclaim(self, idle_capacity: int) -> None:
        """Shrinks the buffer back when it has grown past ``idle_capacity``."""
        library.soyokaze_read_buffer_reclaim(self.handle, idle_capacity)

    def __len__(self) -> int:
        return self.len()

    def __repr__(self) -> str:
        return f"Buffer({self.len()} octets)"

class Fields:
    """The pseudo-field vocabulary HTTP/2 and HTTP/3 send a message as."""

    PSEUDO_REQUEST: ClassVar[Tuple[str, ...]] = tuple(
        library.soyokaze_pseudo_request_name(index).text() or ""
        for index in range(library.soyokaze_pseudo_request_count())
    )
    """The pseudo-fields a request carries, in the order they are sent."""

    PSEUDO_RESPONSE: ClassVar[Tuple[str, ...]] = tuple(
        library.soyokaze_pseudo_response_name(index).text() or ""
        for index in range(library.soyokaze_pseudo_response_count())
    )
    """The pseudo-fields a response carries."""

    CONNECTION_SPECIFIC: ClassVar[Tuple[str, ...]] = tuple(
        library.soyokaze_connection_specific_name(index).text() or ""
        for index in range(library.soyokaze_connection_specific_count())
    )
    """The fields that belong to one HTTP/1.x connection and never travel above it."""

    @classmethod
    def connection_specific(cls, name: Union[str, bytes]) -> bool:
        """Whether a field belongs to one HTTP/1.x connection."""
        encoded = ffi.Library.encoded(name)
        return bool(library.soyokaze_connection_specific(encoded, len(encoded)))

    @classmethod
    def status(cls, status_code: int) -> str:
        """A status code as a ``:status`` value."""
        return library.soyokaze_pseudo_status(status_code).take().decode()

    @classmethod
    def of(cls, message: Message) -> List[HeaderField]:
        """The field section a message is sent as.

        Pseudo-fields come first, then the ordinary fields with the
        connection-specific ones dropped.
        """
        out, error = ctypes.c_void_p(), Error.out()
        Error.raise_for(library.soyokaze_fields_of_message(message.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return FieldSection.taken(out)

    @classmethod
    def message(cls, fields: Iterable[Tuple[Union[str, bytes], Union[str, bytes]]], version: Version) -> Message:
        """The message a decoded field section stands for.

        ``version`` is the version that framed the section, HTTP/2 or HTTP/3;
        it has no default, as in the crate, since the two differ in what the
        section may hold.
        """
        section = library.soyokaze_fields_new()
        try:
            for name, value in fields:
                encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
                if not library.soyokaze_fields_append(section, encoded_name, len(encoded_name), encoded_value, len(encoded_value)):
                    raise ProtocolError("a field name is not UTF-8")

            out, error = ctypes.c_void_p(), Error.out()
            status = library.soyokaze_fields_to_message(section, int(version), ctypes.byref(out), ctypes.byref(error))
        finally:
            library.soyokaze_fields_free(section)
        Error.raise_for(status, error)
        return Message.adopt(out)

    @classmethod
    def into_message(cls, fields: Iterable[Tuple[Union[str, bytes], Union[str, bytes]]], version: Version) -> Message:
        """The message a decoded field section stands for. The same as :meth:`message`."""
        return cls.message(fields, version)
