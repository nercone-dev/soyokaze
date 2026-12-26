"""HTTP/3.

The wire format on its own: every :class:`Frame`, the :class:`StreamKind` a
unidirectional stream announces itself as, and the :class:`Settings` both ends
exchange. A frame is built and read exactly as an HTTP/2 one is — the two
versions are kept interchangeable here on purpose.
"""

import ctypes
import builtins
import enum

from typing import ClassVar, List, Optional, Sequence, Tuple, Union

from .. import ffi
from ..errors import Error, InvalidError, Status
from ..ffi import library
from ..types import Limits

class H3Limits:
    """What one HTTP/3 connection may spend on the peer's behalf."""

    FIELDS: ClassVar[List[str]] = [name for name, kind in ffi.H3Limits._fields_]

    max_message_size: int
    max_message_body_size: int
    max_decompressed_body_size: int
    max_headers_size: int
    max_header_count: int
    max_concurrent_streams: int
    max_connection_buffer_size: int
    max_premature_resets: int
    max_requests_per_connection: int
    max_encoder_table_size: int
    qpack_block_timeout: float
    qpack_feedback_delay: float
    qpack_feedback_timeout: float
    max_peer_uni_streams: int
    max_outstanding_sections: int
    max_blocked_streams: int
    tunnel_backlog: int
    command_backlog: int
    stream_chunk_size: int
    idle_capacity: int
    receive_timeout: float
    send_timeout: float
    min_body_rate: int
    body_rate_grace: float
    zstd_level: int
    brotli_quality: int
    brotli_window: int
    deflate_level: int
    keepalive_interval: float
    keepalive_timeout: float
    max_datagram_size: int
    max_queued_datagrams: int
    grease: bool
    content_codings: bool

    def __init__(self, **ceilings: Union[int, float]) -> None:
        defaults = library.soyokaze_h3_limits_default()

        for name in self.FIELDS:
            setattr(self, name, getattr(defaults, name))

        for name, value in ceilings.items():
            if name not in self.FIELDS:
                raise TypeError(f"{name!r} is not a limit")
            setattr(self, name, value)

    @classmethod
    def taken(cls, struct: ffi.H3Limits) -> "H3Limits":
        """The :class:`H3Limits` a ``soyokaze_h3_limits_t`` stands for."""
        return cls(**{name: getattr(struct, name) for name in cls.FIELDS})

    @classmethod
    def of(cls, limits: Optional[Limits]) -> "H3Limits":
        """The limits a :class:`Limits <soyokaze.types.Limits>` narrows a connection to."""
        struct = Limits.argument(limits)
        return cls.taken(library.soyokaze_h3_limits_of(Limits.pointer(struct)))

    def __repr__(self) -> str:
        return f"H3Limits(max_concurrent_streams={self.max_concurrent_streams})"

class Code(enum.IntEnum):
    """The HTTP/3 and QPACK error codes, as they close a stream or a connection."""

    NO_ERROR = 0x0100
    GENERAL_PROTOCOL_ERROR = 0x0101
    INTERNAL_ERROR = 0x0102
    STREAM_CREATION_ERROR = 0x0103
    CLOSED_CRITICAL_STREAM = 0x0104
    FRAME_UNEXPECTED = 0x0105
    FRAME_ERROR = 0x0106
    EXCESSIVE_LOAD = 0x0107
    ID_ERROR = 0x0108
    SETTINGS_ERROR = 0x0109
    MISSING_SETTINGS = 0x010A
    REQUEST_REJECTED = 0x010B
    REQUEST_CANCELLED = 0x010C
    REQUEST_INCOMPLETE = 0x010D
    MESSAGE_ERROR = 0x010E
    CONNECT_ERROR = 0x010F
    VERSION_FALLBACK = 0x0110
    DATAGRAM_ERROR = 0x33
    QPACK_DECOMPRESSION_FAILED = 0x0200
    QPACK_ENCODER_STREAM_ERROR = 0x0201
    QPACK_DECODER_STREAM_ERROR = 0x0202

    def name_of(self) -> str:
        """A fixed name for the code."""
        return library.soyokaze_h3_error_code_name(int(self)).text() or ""

class StreamKind(enum.IntEnum):
    """What a unidirectional stream announces itself as.

    A request stream is bidirectional and announces nothing, so it has no wire
    number of its own.
    """

    CONTROL = 0x00
    PUSH = 0x01
    QPACK_ENCODER = 0x02
    QPACK_DECODER = 0x03
    REQUEST = 0x04

    def code(self) -> Optional[int]:
        """The code the stream announces itself with, or ``None``."""
        code = library.soyokaze_h3_stream_kind_code(int(self))
        return None if code < 0 else code

    @classmethod
    def from_code(cls, code: int) -> Optional["StreamKind"]:
        """The stream kind a code names, or ``None``."""
        kind = library.soyokaze_h3_stream_kind_from_code(code)
        return None if kind < 0 else cls(kind)

class FrameType(enum.IntEnum):
    """Which frame this is, as the wire numbers them."""

    DATA = 0x00
    HEADERS = 0x01
    CANCEL_PUSH = 0x03
    SETTINGS = 0x04
    PUSH_PROMISE = 0x05
    GOAWAY = 0x07
    MAX_PUSH_ID = 0x0D
    PRIORITY_UPDATE_REQUEST = 0xF0700
    PRIORITY_UPDATE_PUSH = 0xF0701

    RESERVED: ClassVar[Tuple[int, ...]]

    def code(self) -> int:
        """The wire number of this frame type."""
        return int(self)

    @classmethod
    def from_code(cls, code: int) -> Optional["FrameType"]:
        """The frame type a wire number names, or ``None``."""
        return cls(code) if library.soyokaze_h3_frame_type_known(code) else None

FrameType.RESERVED = tuple(
    library.soyokaze_h3_reserved_frame(index)
    for index in range(library.soyokaze_h3_reserved_frame_count())
)
"""The frame types reserved to catch a peer that is speaking HTTP/2."""

class Settings:
    """The parameters one end of a connection has announced.

    ``max_field_section_size`` is ``None`` when the peer sets no ceiling.
    """

    QPACK_MAX_TABLE_CAPACITY: ClassVar[int] = library.soyokaze_h3_setting_qpack_max_table_capacity()
    MAX_FIELD_SECTION_SIZE: ClassVar[int] = library.soyokaze_h3_setting_max_field_section_size()
    QPACK_BLOCKED_STREAMS: ClassVar[int] = library.soyokaze_h3_setting_qpack_blocked_streams()
    ENABLE_CONNECT_PROTOCOL: ClassVar[int] = library.soyokaze_h3_setting_enable_connect_protocol()
    H3_DATAGRAM: ClassVar[int] = library.soyokaze_h3_setting_h3_datagram()

    RESERVED: ClassVar[Tuple[int, ...]] = tuple(
        library.soyokaze_h3_reserved_setting(index)
        for index in range(library.soyokaze_h3_reserved_setting_count())
    )
    """The settings identifiers reserved to catch a peer that is speaking HTTP/2."""

    qpack_max_table_capacity: int
    qpack_blocked_streams: int
    max_field_section_size: Optional[int]
    enable_connect_protocol: bool
    h3_datagram: bool

    def __init__(self, qpack_max_table_capacity: int, qpack_blocked_streams: int, max_field_section_size: Optional[int], enable_connect_protocol: bool, h3_datagram: bool = False) -> None:
        """Settings holding exactly these values, as the crate's struct literal.

        :meth:`default` is the crate's ``Settings::default()``; start from it
        and change the fields wanted, as ``..Settings::default()`` does.
        """
        self.qpack_max_table_capacity = qpack_max_table_capacity
        self.qpack_blocked_streams = qpack_blocked_streams
        self.max_field_section_size = max_field_section_size
        self.enable_connect_protocol = enable_connect_protocol
        self.h3_datagram = h3_datagram

    @classmethod
    def default(cls) -> "Settings":
        """The settings this library advertises unless told otherwise: the crate's ``Settings::default()``."""
        return cls.taken(library.soyokaze_h3_settings_default())

    @classmethod
    def taken(cls, struct: ffi.H3Settings) -> "Settings":
        """The :class:`Settings` a ``soyokaze_h3_settings_t`` stands for."""
        return cls(
            struct.qpack_max_table_capacity,
            struct.qpack_blocked_streams,
            None if struct.max_field_section_size < 0 else struct.max_field_section_size,
            struct.enable_connect_protocol,
            struct.h3_datagram,
        )

    @classmethod
    def peer(cls) -> "Settings":
        """The settings a peer is assumed to hold until it says otherwise."""
        return cls.taken(library.soyokaze_h3_settings_peer())

    def build(self) -> ffi.H3Settings:
        """The ``soyokaze_h3_settings_t`` this stands for."""
        return ffi.H3Settings(
            self.qpack_max_table_capacity,
            self.qpack_blocked_streams,
            -1 if self.max_field_section_size is None else self.max_field_section_size,
            self.enable_connect_protocol,
            self.h3_datagram,
        )

    def parameters(self) -> List[Tuple[int, int]]:
        """The identifier and value pairs these settings would be sent as."""
        struct = self.build()
        count: int = library.soyokaze_h3_settings_parameter_count(ctypes.byref(struct))
        pairs: List[Tuple[int, int]] = []

        for index in range(count):
            parameter = library.soyokaze_h3_settings_parameter(ctypes.byref(struct), index)
            pairs.append((parameter.id, parameter.value))

        return pairs

    def apply(self, id: int, value: int) -> None:
        """Applies one parameter the peer sent.

        A parameter this library does not know is accepted and ignored, which
        is what the protocol asks for; a reserved one ends the connection,
        since it means the peer is speaking HTTP/2.
        """
        struct = self.build()
        error = Error.out()
        Error.raise_for(library.soyokaze_h3_settings_apply(ctypes.byref(struct), id, value, ctypes.byref(error)), error)

        applied = self.taken(struct)
        for name in ("qpack_max_table_capacity", "qpack_blocked_streams", "max_field_section_size", "enable_connect_protocol", "h3_datagram"):
            setattr(self, name, getattr(applied, name))

    def __repr__(self) -> str:
        return f"Settings(qpack_max_table_capacity={self.qpack_max_table_capacity})"

class Frame:
    """One HTTP/3 frame.

    Built by the constructor that names it and read back through the
    accessors, exactly as an HTTP/2 frame is.
    """

    handle: Optional[int]

    def __init__(self, handle: Optional[int]) -> None:
        self.handle = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_h3_frame_free(self.handle)
            self.handle = None

    @classmethod
    def built(cls, handle: Optional[int]) -> "Frame":
        """The frame a constructor handed back, or :class:`InvalidError` when it refused.

        A constructor refuses a frame that could not be written out
        faithfully: for one, a number it carries is past what a variable-length integer holds.
        """
        if not handle:
            raise InvalidError("the frame was refused")
        return cls(handle)

    @classmethod
    def Data(cls, data: Union[str, bytes]) -> "Frame":
        """Message body octets."""
        data = ffi.Library.encoded(data)
        return cls.built(library.soyokaze_h3_frame_data(data, len(data)))

    @classmethod
    def Headers(cls, block: Union[str, bytes]) -> "Frame":
        """A QPACK-compressed field section."""
        block = ffi.Library.encoded(block)
        return cls.built(library.soyokaze_h3_frame_headers(block, len(block)))

    @classmethod
    def CancelPush(cls, push_id: int) -> "Frame":
        """A promised push is no longer wanted."""
        return cls.built(library.soyokaze_h3_frame_cancel_push(push_id))

    @classmethod
    def Settings(cls, params: Sequence[Tuple[int, int]]) -> "Frame":
        """Connection parameters, as identifier and value pairs."""
        array = (ffi.H3Parameter * len(params))(*[ffi.H3Parameter(id, value) for id, value in params])
        return cls.built(library.soyokaze_h3_frame_settings(array, len(params)))

    @classmethod
    def PushPromise(cls, push_id: int, block: Union[str, bytes]) -> "Frame":
        """A promised stream. Refused here, since push is disabled."""
        block = ffi.Library.encoded(block)
        return cls.built(library.soyokaze_h3_frame_push_promise(push_id, block, len(block)))

    @classmethod
    def GoAway(cls, id: int) -> "Frame":
        """No further requests will be accepted."""
        return cls.built(library.soyokaze_h3_frame_goaway(id))

    @classmethod
    def MaxPushID(cls, push_id: int) -> "Frame":
        """How far push identifiers may go."""
        return cls.built(library.soyokaze_h3_frame_max_push_id(push_id))

    @classmethod
    def PriorityUpdate(cls, push: bool, id: int, value: Union[str, bytes]) -> "Frame":
        """The new priority of the request stream, or with ``push`` the push, named ``id`` (RFC 9218 §7.2)."""
        value = ffi.Library.encoded(value)
        return cls.built(library.soyokaze_h3_frame_priority_update(push, id, value, len(value)))

    @classmethod
    def parse(cls, buffer: Union[str, bytes]) -> Tuple[int, Optional["Frame"]]:
        """Reads one frame, returning ``(read, frame)``.

        ``frame`` is ``None`` when more octets are needed; a non-zero ``read``
        alongside it means a frame type this library does not know was skipped.
        """
        data = ffi.Library.encoded(buffer)
        out, read, error = ctypes.c_void_p(), ctypes.c_size_t(), Error.out()
        status = library.soyokaze_h3_frame_decode(data, len(data), ctypes.byref(out), ctypes.byref(read), ctypes.byref(error))
        if Status(status) == Status.CLOSED:
            return read.value, None
        Error.raise_for(status, error)
        return read.value, cls(out.value)

    def kind(self) -> FrameType:
        """Which frame this is."""
        return FrameType(library.soyokaze_h3_frame_kind(self.handle))

    def bytes(self) -> Optional[bytes]:
        """The octets the frame carries, or ``None`` when it carries none."""
        return library.soyokaze_h3_frame_bytes(self.handle).bytes()

    def id(self) -> Optional[int]:
        """The identifier the frame carries, or ``None``."""
        id = library.soyokaze_h3_frame_id(self.handle)
        return None if id < 0 else id

    def parameters(self) -> List[Tuple[int, int]]:
        """The identifier and value pairs a ``SETTINGS`` frame carries."""
        count: int = library.soyokaze_h3_frame_parameter_count(self.handle)
        pairs: List[Tuple[int, int]] = []

        for index in range(count):
            parameter = library.soyokaze_h3_frame_parameter(self.handle, index)
            pairs.append((parameter.id, parameter.value))

        return pairs

    def payload_len(self) -> int:
        """How long the frame's payload is."""
        return library.soyokaze_h3_frame_payload_len(self.handle)

    def encode(self) -> builtins.bytes:
        """The frame as it sits on the wire, type and length included."""
        return library.soyokaze_h3_frame_encode(self.handle).take()

    def payload(self) -> builtins.bytes:
        """The frame's payload alone."""
        return library.soyokaze_h3_frame_payload(self.handle).take()

    def __repr__(self) -> str:
        return f"Frame({self.kind().name})"
