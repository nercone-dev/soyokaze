"""Server-sent events: reading a ``text/event-stream`` body.

Mirrors the crate's ``sse`` module. :class:`EventStream` is the parser of the
HTML Living Standard §9.2.5 "Parsing an event stream" and §9.2.6
"Interpreting an event stream". It is fed the body in pieces of any size,
split anywhere, and hands back each :class:`Event` once the blank line that
ends it has arrived::

    stream = EventStream()
    stream.push(b"event: quote\\ndata: YH")
    stream.push(b"OO\\r\\n\\r\\n")
    event = stream.next_event()  # Event("quote", "YHOO", "")
"""

import ctypes
import threading

from typing import Optional, Union

from . import ffi
from .errors import Error, InvalidError
from .ffi import library

class Event:
    """One event, as HTML §9.2.6 dispatches it."""

    event: str
    """The event type: the last ``event`` field, or ``"message"``."""

    data: str
    """The ``data`` fields joined with U+000A LINE FEED, without a final one."""

    id: str
    """The last event ID when the event was dispatched; empty when none has
    been set."""

    def __init__(self, event: str, data: str, id: str) -> None:
        self.event = event
        self.data = data
        self.id = id

    @classmethod
    def adopt(cls, handle: int) -> "Event":
        """The value a ``soyokaze_event_t`` holds, freeing the handle."""
        try:
            return cls(library.soyokaze_event_type(handle).text() or "", library.soyokaze_event_data(handle).text() or "", library.soyokaze_event_id(handle).text() or "")
        finally:
            library.soyokaze_event_free(handle)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Event):
            return NotImplemented
        return (self.event, self.data, self.id) == (other.event, other.data, other.id)

    def __repr__(self) -> str:
        return f"Event({self.event!r}, {self.data!r}, {self.id!r})"

class EventLimits:
    """How much one event stream may hold in memory. Each count means what
    the crate's does."""

    MAX_LINE: int = int(library.soyokaze_event_limits_default().max_line)
    """The default for :attr:`max_line`: 64 KiB."""

    MAX_EVENT: int = int(library.soyokaze_event_limits_default().max_event)
    """The default for :attr:`max_event`: 1 MiB."""

    max_line: int
    """The longest line, in octets, without its line ending; also bounds an
    event type and an event ID."""

    max_event: int
    """The most octets an event's data may gather."""

    def __init__(self, max_line: Optional[int] = None, max_event: Optional[int] = None) -> None:
        self.max_line = self.MAX_LINE if max_line is None else max_line
        self.max_event = self.MAX_EVENT if max_event is None else max_event

    def build(self) -> ffi.EventLimits:
        """The C struct, ``soyokaze_event_limits_t``."""
        if self.max_line < 0 or self.max_event < 0:
            raise InvalidError("a count cannot be negative")
        return ffi.EventLimits(self.max_line, self.max_event)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EventLimits):
            return NotImplemented
        return (self.max_line, self.max_event) == (other.max_line, other.max_event)

    def __repr__(self) -> str:
        return f"EventLimits({self.max_line}, {self.max_event})"

class EventStream:
    """An incremental ``text/event-stream`` parser (HTML §9.2.5, §9.2.6).

    :meth:`push` adds octets as they arrive; :meth:`next_event` reads the
    lines they complete and returns the next event dispatched, if any. Call
    it until it returns ``None`` before pushing again. An error ends the
    stream: :meth:`next_event` then returns ``None`` and :meth:`push` raises.

    Calls on one stream from several threads are taken one at a time.
    """

    MEDIA_TYPE: str = library.soyokaze_event_stream_media_type().text() or ""
    """The media type of an event stream, for ``Content-Type`` and
    ``Accept``."""

    handle: Optional[int]
    lock: threading.Lock

    def __init__(self, limits: Optional[EventLimits] = None) -> None:
        """An empty stream that holds no more than ``limits`` allow."""
        struct = None if limits is None else ctypes.byref(limits.build())
        self.lock = threading.Lock()
        self.handle = library.soyokaze_event_stream_new(struct)

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_event_stream_free(self.handle)
            self.handle = None

    def push(self, chunk: Union[str, bytes]) -> None:
        """Adds the next octets of the body. They may split a line, a line
        ending or a UTF-8 sequence anywhere. Raises :class:`InvalidError`
        once the stream has ended."""
        encoded = ffi.Library.encoded(chunk)
        error = Error.out()
        with self.lock:
            status: int = library.soyokaze_event_stream_push(self.handle, encoded, len(encoded), ctypes.byref(error))
        Error.raise_for(status, error)

    def finish(self) -> None:
        """Marks the end of the body. Lines already complete are still read;
        after them, a partial line and an event without its blank line are
        discarded (HTML §9.2.6)."""
        with self.lock:
            library.soyokaze_event_stream_finish(self.handle)

    def next_event(self) -> Optional[Event]:
        """The next event the lines pushed so far dispatch, or ``None``.

        Raises :class:`LimitError <soyokaze.errors.LimitError>` when a line
        or an event's data grows past :class:`EventLimits`; the stream has
        ended then.
        """
        handle = ctypes.c_void_p()
        error = Error.out()
        with self.lock:
            status: int = library.soyokaze_event_stream_next_event(self.handle, ctypes.byref(handle), ctypes.byref(error))
        Error.raise_for(status, error)
        return None if not handle.value else Event.adopt(handle.value)

    def last_event_id(self) -> str:
        """The last event ID string (HTML §9.2.6), which a reconnecting
        client sends as ``Last-Event-ID``; empty when there is none."""
        with self.lock:
            return library.soyokaze_event_stream_last_event_id(self.handle).text() or ""

    def retry(self) -> Optional[int]:
        """The reconnection time, in milliseconds, from the last valid
        ``retry`` field, or ``None``."""
        out = ctypes.c_uint64()
        with self.lock:
            present: bool = library.soyokaze_event_stream_retry(self.handle, ctypes.byref(out))
        return out.value if present else None
