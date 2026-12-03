"""The error every fallible operation in the bindings reports.

:class:`Status` mirrors ``soyokaze_status_t``, and each failing status has an
exception class of its own, all under :class:`Error` — the same grading as the
crate's ``Error`` enum, plus the statuses the boundary itself raises
(:class:`InvalidError` for an argument the boundary refuses, which the crate
also raises as ``Error::Invalid``, and :class:`RuntimeError` and
:class:`PanicError`, which only the C ABI has).

Each exception carries the crate's payload as :attr:`Error.reason` and reads,
through ``str()``, exactly as the crate's ``Display`` renders the same
failure: ``ProtocolError("bad frame")`` reads ``protocol violation: bad
frame``, just as ``Error::Protocol("bad frame".into())`` does.
"""

import builtins
import ctypes
import enum

from typing import Any, Callable, ClassVar, Optional, Tuple, Type

from .ffi import library

class Status(enum.IntEnum):
    """What a call did, as the C ABI reports it."""

    OK = 0
    CLOSED = 1
    PROTOCOL = 2
    LIMIT = 3
    STREAM = 4
    TIMEOUT = 5
    TLS = 6
    VERSION = 7
    IO = 8
    INVALID = 9
    RUNTIME = 10
    PANIC = 11

    def message(self) -> str:
        """A fixed description of the status."""
        text: Optional[str] = library.soyokaze_status_message(int(self)).text()
        return "" if text is None else text

class Error(Exception):
    """A failure, with the status and reason that go with it.

    ``reason`` is the payload the crate's variant carries, without the prefix
    ``str()`` adds. ``id`` and ``code`` are set on a :class:`StreamError`,
    which names the one stream that failed and the protocol error code it is
    reset with — the crate's ``Error::Stream { id, code, reason }``; on every
    other failure they are ``None``.
    """

    status: ClassVar[Status] = Status.INVALID

    reason: str
    id: Optional[int]
    code: Optional[int]

    def __init__(self, reason: str = "", *, id: Optional[int] = None, code: Optional[int] = None, message: Optional[str] = None) -> None:
        self.reason = reason
        self.id = id
        self.code = code
        super().__init__(message if message is not None else self.render())

    def render(self) -> str:
        """The failure as the crate's ``Display`` renders it.

        Rendered by the library itself, so the text cannot drift from the
        crate's. :class:`RuntimeError` and :class:`PanicError` have no crate
        variant behind them and read as their status's description followed by
        the reason.
        """
        if self.status in (Status.RUNTIME, Status.PANIC):
            return f"{self.status.message()}: {self.reason}" if self.reason else self.status.message()

        # A reason carrying lone surrogates is still rendered, with them
        # replaced, rather than failing while the error is being raised.
        reason = self.reason.encode("utf-8", "replace")
        if self.status == Status.STREAM:
            handle = library.soyokaze_error_stream(self.id or 0, self.code or 0, reason, len(reason))
        else:
            handle = library.soyokaze_error_new(int(self.status), reason, len(reason))
        if not handle:
            return self.reason

        text: Optional[str] = library.soyokaze_error_message(handle).text()
        library.soyokaze_error_free(handle)
        return self.reason if text is None else text

    @classmethod
    def restore(cls, reason: str, id: Optional[int], code: Optional[int], message: str) -> "Error":
        """The error :meth:`__reduce__` describes, rebuilt as it was."""
        return cls(reason, id=id, code=code, message=message)

    def __reduce__(self) -> Tuple[Callable[..., "Error"], Tuple[Any, ...]]:
        """Pickles and copies the error with its reason, stream and rendering intact.

        The default would call the class with ``str(self)`` alone, which a
        :class:`StreamError` refuses and every other class would render a
        second time.
        """
        return (type(self).restore, (self.reason, self.id, self.code, str(self)))

    @classmethod
    def tls(cls, reason: str) -> "TLSError":
        """A TLS failure, as the crate raises one."""
        return TLSError(reason)

    @classmethod
    def quic(cls, reason: str) -> "IOError":
        """A failure from the QUIC layer, which reads as an I/O failure."""
        return IOError(reason)

    @classmethod
    def stream(cls, id: int, code: int, reason: str) -> "StreamError":
        """A :class:`StreamError` for stream ``id``, to be reset with ``code``."""
        return StreamError(reason, id=id, code=code)

    def on_stream(self, id: int, code: int) -> "Error":
        """Narrows a connection-wide failure to one stream.

        A protocol or limit failure becomes a :class:`StreamError` carrying
        the same reason, so the stream is reset instead of the connection;
        everything else comes back unchanged, because it is not something one
        stream can absorb.
        """
        if self.status not in (Status.PROTOCOL, Status.LIMIT):
            return self
        return StreamError(self.reason, id=id, code=code)

    @classmethod
    def of(cls, status: int) -> Type["Error"]:
        """The class a failing status is reported as.

        Read off the subclasses themselves, so a status gains an exception of
        its own simply by something subclassing this and naming it.
        """
        for subclass in cls.__subclasses__():
            if subclass.status == status:
                return subclass
        return cls

    @classmethod
    def out(cls) -> ctypes.c_void_p:
        """A fresh ``error`` out parameter, to pass by reference."""
        return ctypes.c_void_p()

    @classmethod
    def raise_for(cls, status: int, error: ctypes.c_void_p) -> None:
        """Raises what a failing call reported, or returns on success.

        ``error`` is the ``ctypes.c_void_p`` an ``error`` out parameter was
        written through; the handle is read and freed here.
        """
        status = Status(status)

        if status == Status.OK:
            return

        message: Optional[str] = None
        reason: Optional[str] = None
        stream_id: int = -1
        code: int = -1
        if error and error.value:
            message = library.soyokaze_error_message(error).text()
            reason = library.soyokaze_error_reason(error).text()
            stream_id = library.soyokaze_error_stream_id(error)
            code = library.soyokaze_error_code(error)
            library.soyokaze_error_free(error)

        raise cls.of(status)(
            "" if reason is None else reason,
            id=None if stream_id < 0 else stream_id,
            code=None if code < 0 else code,
            message=message,
        )

class ClosedError(Error):
    """The peer closed the connection, or it was closed under us."""

    status = Status.CLOSED

class ProtocolError(Error):
    """The peer broke the protocol."""

    status = Status.PROTOCOL

class LimitError(Error):
    """The peer went past one of the ceilings in the limits."""

    status = Status.LIMIT

class StreamError(Error):
    """One stream failed; the connection itself stays usable.

    ``id`` is the stream that failed and ``code`` the protocol error code to
    reset it with, both required, as on the crate's ``Error::Stream``.
    """

    status = Status.STREAM

    id: int
    code: int

    def __init__(self, reason: str = "", *, id: Optional[int] = None, code: Optional[int] = None, message: Optional[str] = None) -> None:
        if id is None or code is None:
            raise builtins.TypeError("a StreamError names the stream that failed and the code to reset it with")
        super().__init__(reason, id=id, code=code, message=message)

class TimeoutError(Error, builtins.TimeoutError):
    """An operation ran past its deadline.

    Also a builtin :class:`TimeoutError`, so code that catches the builtin
    catches this as well, whichever of the two names it was written against.
    """

    status = Status.TIMEOUT

class TLSError(Error):
    """The TLS handshake failed, or a TLS object could not be built."""

    status = Status.TLS

class VersionError(Error):
    """No usable HTTP version could be agreed on."""

    status = Status.VERSION

class IOError(Error, builtins.OSError):
    """The transport underneath failed.

    Also a builtin :class:`OSError`, for the same reason as
    :class:`TimeoutError`.
    """

    status = Status.IO

class InvalidError(Error):
    """The caller asked for something that cannot be done.

    Raised for an argument the boundary refuses and for a mistake the library
    itself reports as ``Error::Invalid`` (a malformed URL, an operation the
    protocol forbids on this side), never for something the peer did.
    """

    status = Status.INVALID

class RuntimeError(Error, builtins.RuntimeError):
    """The runtime could not be built, or the call was made without one.

    The crate's ``Error`` has no such variant: this mirrors the C ABI's
    ``SOYOKAZE_STATUS_RUNTIME``, which the boundary raises itself when the
    runtime a call needs is missing or cannot be built, so a status coming
    back across the boundary always has a class to be raised as.

    Also a builtin :class:`RuntimeError`, for the same reason as
    :class:`TimeoutError`.
    """

    status = Status.RUNTIME

class PanicError(Error):
    """The library panicked during the call: a bug in the library.

    The crate's ``Error`` has no such variant: this mirrors the C ABI's
    ``SOYOKAZE_STATUS_PANIC``, which the boundary raises in place of letting a
    panic unwind into the caller (which would abort the process). The handles
    the call was given may be left half-changed, and are fit only to be freed.
    """

    status = Status.PANIC
