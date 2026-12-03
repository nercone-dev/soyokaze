"""HTTP Strict Transport Security.

:class:`HSTSPolicy` is the ``Strict-Transport-Security`` field itself — a
server builds one to send, a client parses one it received — and
:class:`HSTSStore` is the client-side memory of which hosts insist on TLS.
"""

import ctypes

from typing import TYPE_CHECKING, Optional, Union

from . import ffi
from .types import Limits
from .errors import InvalidError
from .ffi import library

if TYPE_CHECKING:
    from .api.client import Client

class HSTSLimits:
    """What one :class:`HSTSStore` may remember.

    A :class:`Limits` converts into one through :meth:`from_limits`, as the
    crate's ``From<Limits>`` does, and a store accepts either.
    """

    max_hsts_entries: int = library.soyokaze_hsts_default_max_entries()
    """How many hosts a store may remember unless told otherwise."""

    def __init__(self, max_hsts_entries: Optional[int] = None) -> None:
        if max_hsts_entries is not None:
            self.max_hsts_entries = max_hsts_entries

    @classmethod
    def from_limits(cls, limits: Limits) -> "HSTSLimits":
        """The store ceiling a full :class:`Limits` carries."""
        return cls(limits.max_hsts_entries)

    @classmethod
    def into(cls, limits: Union["HSTSLimits", Limits]) -> "HSTSLimits":
        """``limits`` as :class:`HSTSLimits`: the crate's ``impl Into<HSTSLimits>``."""
        if isinstance(limits, Limits):
            return cls.from_limits(limits)
        if isinstance(limits, HSTSLimits):
            return limits
        raise InvalidError(f"{type(limits).__name__} is neither HSTSLimits nor Limits")

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HSTSLimits):
            return NotImplemented
        return self.max_hsts_entries == other.max_hsts_entries

    def __repr__(self) -> str:
        return f"HSTSLimits({self.max_hsts_entries})"

class HSTSPolicy:
    """One ``Strict-Transport-Security`` policy.

    ``HSTSPolicy(max_age)`` is the crate's ``HSTSPolicy::new(max_age)``: a
    policy covering this host alone, not asking to be preloaded.
    """

    MAX_AGE: int = 1 << 31
    """The longest lifetime, in seconds, a stored policy is given: 2^31, the
    ceiling RFC 9111 §1.2.2 gives delta-seconds. A larger ``max-age`` is
    clamped to it rather than refused."""

    max_age: int
    include_subdomains: bool
    preload: bool

    def __init__(self, max_age: int, include_subdomains: bool = False, preload: bool = False) -> None:
        self.max_age = max_age
        self.include_subdomains = include_subdomains
        self.preload = preload

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> Optional["HSTSPolicy"]:
        """Reads a field value, or ``None`` when it cannot be trusted.

        ``None`` when a directive repeats, when ``max-age`` is missing, or when
        ``max-age`` is not a run of digits — a field that cannot be trusted
        must not be acted on at all.
        """
        out = ffi.HSTSPolicy()
        encoded = ffi.Library.encoded(value)
        if not library.soyokaze_hsts_policy_parse(encoded, len(encoded), ctypes.byref(out)):
            return None
        return cls(out.max_age, bool(out.include_subdomains), bool(out.preload))

    def build(self) -> str:
        """The field value as text."""
        struct = ffi.HSTSPolicy(self.max_age, self.include_subdomains, self.preload)
        return library.soyokaze_hsts_policy_build(ctypes.byref(struct)).take().decode()

    def value(self) -> str:
        """The field value. The same as :meth:`build`."""
        return self.build()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HSTSPolicy):
            return NotImplemented
        return (self.max_age, self.include_subdomains, self.preload) == (other.max_age, other.include_subdomains, other.preload)

    def __repr__(self) -> str:
        return f"HSTSPolicy({self.build()!r})"

class HSTSStore:
    """A client-side record of which hosts insist on TLS.

    The store reads the clock itself, so lifetimes count from the moment a
    policy is learned. A :class:`Client` keeps its own store; this
    standalone one is for driving the exchange by hand.

    :class:`Client`: soyokaze.client.Client
    """

    owned: bool
    owner: Optional["Client"]
    handle: Optional[int]

    def __init__(self, limits: Optional[Union[HSTSLimits, Limits]] = None, handle: Optional[int] = None, owner: Optional["Client"] = None) -> None:
        """An empty store bounded by ``limits``, or a view of one already built.

        ``limits`` is an :class:`HSTSLimits` or a full :class:`Limits`, whose
        ``max_hsts_entries`` is the one read, as the crate's ``with_limits``
        takes ``impl Into<HSTSLimits>``; ``None`` keeps the defaults.

        A store reached through
        :attr:`Client.store <soyokaze.api.client.Client.store>` belongs to that
        client: it is borrowed rather than owned. ``owner`` is that client,
        held here so the store cannot outlive what it points into.
        """
        self.owned = handle is None
        self.owner = owner
        if handle is not None:
            self.handle = handle
            return

        struct: Optional[ffi.Limits] = None
        if limits is not None:
            struct = Limits(max_hsts_entries=HSTSLimits.into(limits).max_hsts_entries).build()
        self.handle = library.soyokaze_hsts_store_new(Limits.pointer(struct))

    def __del__(self) -> None:
        if getattr(self, "owned", False) and getattr(self, "handle", None):
            library.soyokaze_hsts_store_free(self.handle)
        self.handle = None

    def learn(self, host: Union[str, bytes], header: Union[str, bytes], secure: bool) -> None:
        """Takes in the field a response carried.

        ``secure`` is whether the response arrived over a secure transport;
        the field is ignored outright unless it did, since otherwise it could
        have been injected. It has no default, as in the crate: the caller has
        to say what the transport was. A ``max-age`` of zero withdraws the
        host instead of storing it, and a field that does not parse or a host
        that is an IP address is ignored.
        """
        encoded_host, encoded_header = ffi.Library.encoded(host), ffi.Library.encoded(header)
        library.soyokaze_hsts_store_learn(self.handle, encoded_host, len(encoded_host), encoded_header, len(encoded_header), bool(secure))

    def is_known_host(self, host: Union[str, bytes]) -> bool:
        """Whether ``host`` must be reached over TLS."""
        encoded = ffi.Library.encoded(host)
        return bool(library.soyokaze_hsts_store_is_known_host(self.handle, encoded, len(encoded)))

    @classmethod
    def normalize(cls, host: Union[str, bytes]) -> Optional[str]:
        """The form of a host name the store keys on, or ``None``.

        Strips surrounding brackets and any trailing root dot, and lowercases
        the rest. ``None`` for an empty name and for an IP address, since HSTS
        applies to host names only.
        """
        encoded = ffi.Library.encoded(host)
        normalized: Optional[bytes] = library.soyokaze_hsts_normalize(encoded, len(encoded)).taken()
        return None if normalized is None else normalized.decode()

    @property
    def limits(self) -> HSTSLimits:
        """What this store may remember."""
        return HSTSLimits(library.soyokaze_hsts_store_max_entries(self.handle))

    def __len__(self) -> int:
        return int(library.soyokaze_hsts_store_len(self.handle))

    def prune(self) -> None:
        """Drops every entry that has expired."""
        library.soyokaze_hsts_store_prune(self.handle)
