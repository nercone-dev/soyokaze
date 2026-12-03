"""The server's admission control.

A :class:`Gate` decides whether one more connection is let in: how many are
open, how many one address may hold, and how fast one address may open them. A
:class:`Server <soyokaze.api.server.Server>` builds its own from its
:class:`ServerLimits <soyokaze.api.server.ServerLimits>`, so nothing here needs
calling for an ordinary server; it is here for a caller that admits connections
itself, and for reading what a running server's gate is doing.

An admitted connection hands back a :class:`Permit`, which releases its place
when it is dropped.
"""

import ctypes

from types import TracebackType
from typing import Iterable, List, Literal, Optional, Tuple, Type, Union

from .. import ffi
from ..ffi import library

class Permit:
    """A place in a :class:`Gate`, released when it is dropped."""

    def __init__(self, handle: Optional[int]) -> None:
        self.handle: Optional[int] = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_permit_free(self.handle)
            self.handle = None

    @property
    def ip(self) -> Optional[str]:
        """The address the permit was admitted for, or ``None``."""
        address = library.soyokaze_permit_address(self.handle).taken()
        return None if address is None else address.decode()

    @property
    def gate(self) -> "Gate":
        """The gate the permit was admitted through."""
        return Gate.adopt(library.soyokaze_permit_gate(self.handle))

    def release(self) -> None:
        """Gives the place back at once, rather than waiting to be dropped."""
        if self.handle:
            library.soyokaze_permit_free(self.handle)
            self.handle = None

    def __enter__(self) -> "Permit":
        return self

    def __exit__(self, kind: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> Literal[False]:
        self.release()
        return False

    def __repr__(self) -> str:
        return f"Permit({self.ip!r})"

class Gate:
    """What decides whether one more connection is let in.

    A ``max_connections`` or ``max_connections_per_ip`` of zero lets any number
    through, and an empty ``max_connection_rate`` rate-limits nothing.
    ``max_connection_history`` bounds how many addresses are remembered for rate
    limiting, so the memory a gate uses stays bounded whatever the peer does.
    """

    handle: Optional[int]

    def __init__(self, max_connections: int, max_connections_per_ip: int, max_connection_rate: Iterable[Tuple[float, int]], max_connection_history: int) -> None:
        """A gate with these limits: the crate's ``Gate::new``.

        Every argument is required, as in the crate, so a gate that lets
        everything through is one asked for in so many words.
        """
        rates = list(max_connection_rate)
        array = (ffi.Rate * len(rates))(*[ffi.Rate(period, count) for period, count in rates])
        self.handle = library.soyokaze_gate_new(max_connections, max_connections_per_ip, array, len(rates), max_connection_history)

    @classmethod
    def adopt(cls, handle: int) -> "Gate":
        """A wrapper taking ownership of a ``soyokaze_gate_t`` handle."""
        gate = cls.__new__(cls)
        gate.handle = handle
        return gate

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_gate_free(self.handle)
            self.handle = None

    @property
    def max_connections(self) -> int:
        """How many connections may be open at once, or zero for no ceiling."""
        return int(library.soyokaze_gate_max_connections(self.handle))

    @property
    def max_connections_per_ip(self) -> int:
        """How many connections one address may hold, or zero for no ceiling."""
        return int(library.soyokaze_gate_max_connections_per_ip(self.handle))

    @property
    def max_connection_history(self) -> int:
        """How many addresses are remembered for rate limiting."""
        return int(library.soyokaze_gate_max_connection_history(self.handle))

    @property
    def max_connection_rate(self) -> List[Tuple[float, int]]:
        """The rate limits, as ``(period, count)`` pairs."""
        count = library.soyokaze_gate_rate_count(self.handle)
        rates: List[Tuple[float, int]] = []

        for index in range(count):
            rate = library.soyokaze_gate_rate(self.handle, index)
            rates.append((rate.period, rate.count))

        return rates

    def count(self) -> int:
        """How many connections are open right now."""
        return int(library.soyokaze_gate_count(self.handle))

    def count_for(self, ip: Union[str, bytes]) -> int:
        """How many connections one address, grouped as the gate groups it, holds."""
        encoded = ffi.Library.encoded(ip)
        return int(library.soyokaze_gate_count_for(self.handle, encoded, len(encoded)))

    def window(self) -> float:
        """The longest window any rate limit spans, in seconds."""
        return float(library.soyokaze_gate_window(self.handle))

    def admit(self, ip: Optional[Union[str, bytes]]) -> Optional[Permit]:
        """Admits one more connection, or ``None`` when it is turned away.

        An ``ip`` of ``None`` admits without an address, which counts against
        the total but against no per-address ceiling.
        """
        encoded = None if ip is None else ffi.Library.encoded(ip)
        handle = library.soyokaze_gate_admit(self.handle, encoded, 0 if encoded is None else len(encoded))
        return None if not handle else Permit(handle)

    def sweep(self) -> None:
        """Drops every address whose history has fallen outside the window."""
        library.soyokaze_gate_sweep(self.handle)

    def __repr__(self) -> str:
        return f"Gate({self.count()}/{self.max_connections})"
