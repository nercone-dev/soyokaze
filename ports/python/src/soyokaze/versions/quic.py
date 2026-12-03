"""The seam QUIC is consumed through.

What HTTP/3 needs of QUIC and nothing more: :class:`Varint` is the
variable-length integer every HTTP/3 and QPACK field is written as,
:class:`QUICStreamID` is how stream identifiers are numbered, and
:class:`QUICNegotiated` is what a completed handshake settled on. The
transport itself is driven by the library, so nothing here opens a connection.
"""

import ctypes

from typing import ClassVar, Optional, Sequence, Tuple, Union

from .. import ffi
from ..errors import Error, InvalidError
from ..ffi import library
from ..types import Role, Version
from ..tls import Security

class Varint:
    """The QUIC variable-length integer."""

    MAXIMUM: ClassVar[int] = library.soyokaze_varint_maximum()
    """The largest value one can hold."""

    MAX_SIZE: ClassVar[int] = library.soyokaze_varint_max_size()
    """The most octets one takes."""

    @classmethod
    def len(cls, value: int) -> int:
        """How many octets a value takes when it is written out."""
        return int(library.soyokaze_varint_len(value))

    @classmethod
    def encode(cls, value: int) -> bytes:
        """The value as it sits on the wire.

        Raises :class:`InvalidError` for a value past :data:`MAXIMUM`, which
        no variable-length integer holds.
        """
        encoded: bytes = library.soyokaze_varint_encode(value).take()
        if not encoded:
            raise InvalidError("the value is past what a variable-length integer holds")
        return encoded

    @classmethod
    def decode(cls, input: Union[str, bytes]) -> Tuple[int, int]:
        """Reads one integer, returning ``(read, value)``.

        A truncated integer reads as ``(0, 0)``, which is how the crate reports
        one too.
        """
        encoded = ffi.Library.encoded(input)
        out, read = ctypes.c_uint64(), ctypes.c_size_t()
        if not library.soyokaze_varint_decode(encoded, len(encoded), ctypes.byref(out), ctypes.byref(read)):
            return 0, 0
        return read.value, out.value

    @classmethod
    def only(cls, payload: Union[str, bytes], name: Union[str, bytes]) -> int:
        """Reads a payload that must be exactly one integer.

        ``name`` is what the failure calls the frame, so a caller reads which
        frame was malformed rather than that one was.
        """
        encoded_payload, encoded_name = ffi.Library.encoded(payload), ffi.Library.encoded(name)
        out, error = ctypes.c_uint64(), Error.out()
        Error.raise_for(library.soyokaze_varint_only(encoded_payload, len(encoded_payload), encoded_name, len(encoded_name), ctypes.byref(out), ctypes.byref(error)), error)
        return out.value

class QUICStreamID:
    """How QUIC numbers its streams."""

    STEP: ClassVar[int] = library.soyokaze_quic_stream_step()
    """How far apart two stream identifiers of the same kind are."""

    @classmethod
    def is_bidi(cls, id: int) -> bool:
        """Whether an identifier names a bidirectional stream."""
        return bool(library.soyokaze_quic_stream_is_bidi(id))

    @classmethod
    def is_uni(cls, id: int) -> bool:
        """Whether an identifier names a unidirectional stream."""
        return bool(library.soyokaze_quic_stream_is_uni(id))

    @classmethod
    def client_initiated(cls, id: int) -> bool:
        """Whether an identifier names one the client opened."""
        return bool(library.soyokaze_quic_stream_client_initiated(id))

    @classmethod
    def first_bidi(cls, role: Role) -> int:
        """The first bidirectional stream a role may open."""
        return int(library.soyokaze_quic_stream_first_bidi(int(role)))

    @classmethod
    def first_uni(cls, role: Role) -> int:
        """The first unidirectional stream a role may open."""
        return int(library.soyokaze_quic_stream_first_uni(int(role)))

class QUICNegotiated:
    """What a completed QUIC handshake settled on: the crate's ``QUICNegotiated``.

    ``alpn`` is the ALPN protocol the handshake settled on, empty when none
    was, and ``version`` the QUIC wire version the connection speaks.
    """

    alpn: bytes
    version: int

    def __init__(self, alpn: Union[str, bytes], version: int) -> None:
        self.alpn = ffi.Library.encoded(alpn)
        self.version = version

    def negotiated(self, versions: Sequence[Version]) -> Version:
        """The HTTP version the handshake settled on.

        Read as :meth:`ALPN.negotiated <soyokaze.types.ALPN.negotiated>`
        reads it: an empty ``alpn`` means the peer selected nothing, which
        falls back to the first HTTP/1.x in ``versions`` when one is offered.
        Raises :class:`VersionError <soyokaze.errors.VersionError>` when the
        peer selected something outside ``versions``, or selected nothing and
        ``versions`` offers no HTTP/1.x fallback.
        """
        array = (ctypes.c_int32 * len(versions))(*[int(version) for version in versions])
        alpn: Optional[bytes] = self.alpn if self.alpn else None
        out, error = ctypes.c_int32(), Error.out()
        Error.raise_for(
            library.soyokaze_quic_handshake_negotiated(alpn, 0 if alpn is None else len(alpn), array, len(versions), ctypes.byref(out), ctypes.byref(error)),
            error,
        )
        return Version(out.value)

    def security(self) -> Security:
        """The :class:`Security <soyokaze.tls.Security>` this connection stands for."""
        return Security.taken(library.soyokaze_quic_handshake_security(self.version))

    def __repr__(self) -> str:
        return f"QUICNegotiated({self.alpn!r}, {self.version})"
