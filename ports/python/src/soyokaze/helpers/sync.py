"""Deadlines.

:class:`Timeout` reads the timeouts the :class:`Limits` fields describe — when
one arms a deadline at all, and how long that deadline is — and :class:`Elapsed`
is what a deadline that passed reports. The crate's ``Lock`` has no counterpart
here: it hands back a guard, which is a Rust lifetime and nothing these bindings
could hold.

:class:`Limits`: soyokaze.types.Limits
"""

from typing import Callable, Optional, Tuple

from ..errors import TimeoutError
from ..ffi import library

class Elapsed(TimeoutError):
    """An operation did not finish within the seconds it was given.

    The crate's ``Elapsed`` is an error of its own that converts into
    ``Error::Timeout`` and nothing else; here that conversion is the subclass
    relation, so an :class:`Elapsed` is caught as :class:`soyokaze.TimeoutError`
    (and as the builtin :class:`TimeoutError`). It reads as ``Elapsed`` renders
    itself, and its :attr:`reason` is that same text, which is what the crate's
    conversion carries into ``Error::Timeout``.
    """

    seconds: float

    def __init__(self, seconds: float) -> None:
        text = library.soyokaze_elapsed_message(seconds).take().decode()
        super().__init__(text, message=text)
        self.seconds = seconds

    def __reduce__(self) -> Tuple[Callable[..., "Elapsed"], Tuple[float]]:
        return (Elapsed, (self.seconds,))

class Timeout:
    """The deadlines the :class:`Limits` fields describe.

    :class:`Limits`: soyokaze.types.Limits
    """

    @classmethod
    def armed(cls, seconds: float) -> bool:
        """Whether a timeout in seconds asks for a deadline at all.

        Zero, negative and non-finite values all disable the timeout.
        """
        return bool(library.soyokaze_timeout_armed(seconds))

    @classmethod
    def duration(cls, seconds: float) -> Optional[float]:
        """How long the deadline is, in seconds, or ``None`` when it arms none."""
        nanos: int = library.soyokaze_timeout_nanos(seconds)
        return None if nanos < 0 else nanos / 1_000_000_000
