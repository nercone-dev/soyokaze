"""The content codings a message body may be carried in.

Wraps the crate's own implementation, so what a body is coded as here is
exactly what the library puts on the wire. :class:`Compression` is both the
vocabulary — the tokens ``Content-Encoding`` and ``Accept-Encoding`` are
written in — and the codec those tokens stand for.

:attr:`Compression.AUTO` names nothing on the wire: it is a choice, settled
against what the peer said it accepts just before the body goes out.
"""

import ctypes
import enum

from typing import TYPE_CHECKING, ClassVar, Optional, Tuple, Union

from .. import ffi
from ..errors import Error
from ..ffi import library
from ..helpers.text import Token

if TYPE_CHECKING:
    # types imports this module, so it is imported for type checking only.
    from ..types import Headers

class EncoderSettings:
    """How hard, and with how much memory, each codec encodes.

    Mirrors the crate's ``EncoderSettings``: :attr:`zstd_level`,
    :attr:`brotli_quality` (0-11), :attr:`brotli_window` (the base-2
    logarithm of the window, 10-24) and :attr:`deflate_level` (0-9, for gzip
    and deflate). A value outside a codec's range is brought into it. The
    defaults come from the library; :meth:`compact` gives the settings for
    small memory.
    """

    LEVELS: ClassVar[Tuple[str, ...]] = ("brotli_quality", "brotli_window", "deflate_level")
    """The fields whose zero the ABI writes as a negative number, since its own zero takes the default."""

    zstd_level: int
    brotli_quality: int
    brotli_window: int
    deflate_level: int

    def __init__(self, zstd_level: Optional[int] = None, brotli_quality: Optional[int] = None, brotli_window: Optional[int] = None, deflate_level: Optional[int] = None) -> None:
        self.load(library.soyokaze_encoder_settings_default())

        for name, value in (("zstd_level", zstd_level), ("brotli_quality", brotli_quality), ("brotli_window", brotli_window), ("deflate_level", deflate_level)):
            if value is not None:
                setattr(self, name, int(value))

    @classmethod
    def compact(cls) -> "EncoderSettings":
        """The settings for small memory: the crate's ``EncoderSettings::compact``."""
        settings = cls.__new__(cls)
        settings.load(library.soyokaze_encoder_settings_compact())
        return settings

    @classmethod
    def load_level(cls, value: int) -> int:
        """The crate's value for a quality, window or level the ABI wrote."""
        return 0 if value < 0 else value

    @classmethod
    def build_level(cls, value: int) -> int:
        """The ABI's number for a quality, window or level, which :meth:`load_level` reads back."""
        return -1 if value <= 0 else value

    def load(self, struct: ffi.EncoderSettings) -> None:
        """Takes every setting from a ``soyokaze_encoder_settings_t``."""
        self.zstd_level = struct.zstd_level
        for name in self.LEVELS:
            setattr(self, name, self.load_level(getattr(struct, name)))

    def build(self) -> ffi.EncoderSettings:
        """The ``soyokaze_encoder_settings_t`` this stands for."""
        struct = ffi.EncoderSettings()
        struct.zstd_level = self.zstd_level
        for name in self.LEVELS:
            setattr(struct, name, self.build_level(getattr(self, name)))
        return struct

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EncoderSettings):
            return NotImplemented
        return (self.zstd_level, self.brotli_quality, self.brotli_window, self.deflate_level) == (other.zstd_level, other.brotli_quality, other.brotli_window, other.deflate_level)

    def __repr__(self) -> str:
        return f"EncoderSettings(zstd_level={self.zstd_level}, brotli_quality={self.brotli_quality}, brotli_window={self.brotli_window}, deflate_level={self.deflate_level})"

class Compression(Token):
    """A content coding a body may be carried in."""

    AUTO = 0
    ZSTD = 1
    BROTLI = 2
    GZIP = 3
    DEFLATE = 4

    def as_str(self) -> str:
        """The coding's token, as ``Content-Encoding`` spells it.

        Empty for :attr:`AUTO`, which names no coding and never appears on the
        wire.
        """
        return library.soyokaze_compression_name(int(self)).text() or ""

    @classmethod
    def parse(cls, token: Union[str, bytes]) -> Optional["Compression"]:
        """The coding a token names, ignoring case, or ``None`` for none.

        Never answers :attr:`AUTO`. ``x-gzip`` is read as ``gzip``; a coding
        the library does not implement — ``compress`` and ``identity`` among
        them — names nothing.
        """
        encoded = ffi.Library.encoded(token)
        coding: int = library.soyokaze_compression_parse(encoded, len(encoded))
        return None if coding < 0 else cls(coding)

    @classmethod
    def codings(cls) -> Tuple["Compression", ...]:
        """Every coding that names something, in order of preference."""
        return tuple(cls(library.soyokaze_compression_coding(index)) for index in range(library.soyokaze_compression_count()))

    @classmethod
    def accepted_field(cls) -> str:
        """:meth:`codings` written as an ``Accept-Encoding`` field value."""
        return library.soyokaze_compression_accepted_field().text() or ""

    @classmethod
    def accepted(cls, headers: "Headers") -> Optional["Compression"]:
        """The best coding a field section's ``Accept-Encoding`` permits.

        A coding at ``q=0`` is refused, ``*`` stands for every coding the field
        does not name, and among what is left the first of :meth:`codings`
        wins. ``None`` when nothing is permitted, which is also what an absent
        field means.
        """
        native = headers.build()
        try:
            coding: int = library.soyokaze_compression_accepted(native.peek())
        finally:
            native.release()
        return None if coding < 0 else cls(coding)

    @classmethod
    def applied(cls, headers: "Headers") -> Optional["Compression"]:
        """The coding a field section's ``Content-Encoding`` applied.

        ``None`` when the field is absent, names only ``identity``, names a
        coding the library does not implement, or names more than one — in each
        of those cases the body cannot be decoded and is handed on as it came.
        """
        native = headers.build()
        try:
            coding: int = library.soyokaze_compression_applied(native.peek())
        finally:
            native.release()
        return None if coding < 0 else cls(coding)

    @classmethod
    def encoded(cls, headers: "Headers") -> bool:
        """Whether a field section says the body is coded at all.

        Stays true for a coding the library does not decode, which is what
        makes it the question "is the body still compressed".
        """
        native = headers.build()
        try:
            return bool(library.soyokaze_compression_encoded(native.peek()))
        finally:
            native.release()

    @classmethod
    def quality(cls, entry: Union[str, bytes]) -> float:
        """The quality one entry of a coding list carries.

        An entry with no ``q`` parameter is fully acceptable and reads as 1.
        """
        encoded = ffi.Library.encoded(entry)
        return float(library.soyokaze_compression_quality(encoded, len(encoded)))

    @classmethod
    def qvalue(cls, text: Union[str, bytes]) -> Optional[float]:
        """The quality a ``qvalue`` text names on its own.

        ``None`` for anything outside the grammar RFC 9110 §12.4.2 gives one;
        :meth:`quality` reads the quality a whole list entry carries.
        """
        encoded = ffi.Library.encoded(text)
        read: float = library.soyokaze_compression_qvalue(encoded, len(encoded))
        return None if read < 0 else read

    def encode(self, input: Union[str, bytes], settings: Optional[EncoderSettings] = None) -> bytes:
        """Codes octets in this coding, with ``settings`` (the defaults when ``None``).

        Raises :class:`ProtocolError` for :attr:`AUTO`, which names no coding
        to code in.
        """
        data = ffi.Library.encoded(input)
        out, error = ffi.Buffer(), Error.out()
        native = settings.build() if settings is not None else None
        status = library.soyokaze_compression_encode_with(int(self), data, len(data), ctypes.byref(native) if native is not None else None, ctypes.byref(out), ctypes.byref(error))
        Error.raise_for(status, error)
        return out.take()

    def decode(self, input: Union[str, bytes], max: int) -> bytes:
        """Undoes this coding, producing at most ``max`` octets.

        Raises :class:`LimitError` once the decoded body would pass ``max``,
        which is what stops a small coded body decoding into an enormous one.
        """
        data = ffi.Library.encoded(input)
        out, error = ffi.Buffer(), Error.out()
        status = library.soyokaze_compression_decode(int(self), data, len(data), max, ctypes.byref(out), ctypes.byref(error))
        Error.raise_for(status, error)
        return out.take()

    def __str__(self) -> str:
        return self.as_str()
