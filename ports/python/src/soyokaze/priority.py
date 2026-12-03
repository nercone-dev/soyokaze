"""The Extensible Prioritization Scheme for HTTP (RFC 9218).

:class:`Priority` is the pair of parameters RFC 9218 defines: an urgency
from 0, the most urgent, to 7, and whether a response is useful a piece at a
time. It travels in the ``Priority`` header field and in the PRIORITY_UPDATE
frames of HTTP/2 and HTTP/3. A request asks for one with the ``priority=``
keyword of :meth:`Client.fetch <soyokaze.api.client.Client.fetch>` and the
verbs, and a response already on its way is moved with
:meth:`Connection.prioritize <soyokaze.api.client.Connection.prioritize>`.

The scheme is a hint: a parameter missing, of the wrong type or out of range
is ignored (RFC 9218 §4), and so is a value that does not parse at all.
"""

from typing import ClassVar, Union

from . import ffi
from .errors import InvalidError
from .ffi import library
from .types import Headers

class Priority:
    """The priority of one response: the crate's ``Priority``.

    An urgency past :attr:`LOWEST` is taken as it, as the crate's
    ``Priority::new`` does.
    """

    DEFAULT_URGENCY: ClassVar[int] = 3
    """The urgency a response has when nothing says otherwise."""
    LOWEST: ClassVar[int] = 7
    """The least urgent urgency."""
    FIELD: ClassVar[str] = "priority"
    """The header field's name."""

    def __init__(self, urgency: int = DEFAULT_URGENCY, incremental: bool = False) -> None:
        if not isinstance(urgency, int) or isinstance(urgency, bool):
            raise TypeError(f"an urgency is an int, not {type(urgency).__name__}")
        if urgency < 0:
            raise InvalidError("an urgency is 0 or more")
        self.urgency: int = min(urgency, self.LOWEST)
        self.incremental: bool = bool(incremental)

    @classmethod
    def taken(cls, struct: ffi.Priority) -> "Priority":
        """The priority a ``soyokaze_priority_t`` holds."""
        return cls(struct.urgency, struct.incremental)

    def build(self) -> ffi.Priority:
        """The ``soyokaze_priority_t`` this is."""
        return ffi.Priority(self.urgency, self.incremental)

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> "Priority":
        """What a ``Priority`` field value states, the defaults filling in
        what it leaves out or gets wrong."""
        encoded = ffi.Library.encoded(value)
        return cls.taken(library.soyokaze_priority_parse(encoded, len(encoded)))

    @classmethod
    def of(cls, headers: Headers) -> "Priority":
        """What the ``Priority`` fields of ``headers`` ask for, joined as one
        list (RFC 9110 §5.3), or the default when there are none."""
        lines = headers.get_all_bytes(cls.FIELD)
        return cls.parse(b", ".join(lines)) if lines else cls()

    def merged(self, value: Union[str, bytes]) -> "Priority":
        """This priority with what ``value`` states laid over it, the members
        it leaves out kept: how a server's answer combines with the request
        (RFC 9218 §8)."""
        encoded = ffi.Library.encoded(value)
        return self.taken(library.soyokaze_priority_merged(self.build(), encoded, len(encoded)))

    def to_field(self) -> str:
        """The field value, members at their defaults left out; empty for
        the default itself, which need not be sent."""
        return library.soyokaze_priority_to_field(self.build()).take().decode()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Priority):
            return NotImplemented
        return (self.urgency, self.incremental) == (other.urgency, other.incremental)

    def __hash__(self) -> int:
        return hash((self.urgency, self.incremental))

    def __str__(self) -> str:
        return self.to_field()

    def __repr__(self) -> str:
        return f"Priority(urgency={self.urgency}, incremental={self.incremental})"
