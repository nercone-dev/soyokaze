"""Cookies.

:class:`Cookie` and :class:`SetCookie` are the two sides of the exchange —
what a client sends and what a server sets — and :class:`CookieJar` is the
client-side store that turns one into the other across requests, mirroring
the crate's ``cookies`` module.
"""

import ctypes
import enum
import os

from typing import TYPE_CHECKING, Any, List, Optional, Sequence, Tuple, Union

from . import ffi
from .types import Limits, URL
from .errors import Error, InvalidError
from .ffi import library
from .helpers.text import Token
from .runtime import Serialized

if TYPE_CHECKING:
    from .api.client import Client

class SameSite(Token):
    """The ``SameSite`` attribute of a cookie, as the C ABI numbers it."""

    STRICT = 0
    LAX = 1
    NONE = 2

    def as_str(self) -> str:
        """How the attribute is written out."""
        return library.soyokaze_samesite_name(int(self)).text() or ""

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> Optional["SameSite"]:
        """The attribute a value spells out, or ``None``.

        The value is matched case-insensitively, as the attribute is written.
        """
        encoded = ffi.Library.encoded(value)
        same_site: int = library.soyokaze_samesite_parse(encoded, len(encoded))
        return None if same_site < 0 else cls(same_site)

class CookieLimits:
    """What one :class:`CookieJar` may hold.

    A :class:`Limits` converts into one through :meth:`from_limits`, as the
    crate's ``From<Limits>`` does, and a jar accepts either.
    """

    max_cookies: int = library.soyokaze_cookie_default_max_cookies()
    """How many cookies a jar may hold unless told otherwise."""

    max_cookies_per_domain: int = library.soyokaze_cookie_default_max_cookies_per_domain()
    """How many cookies a jar may hold per registrable domain (``example.com``
    and every host under it) unless told otherwise."""

    def __init__(self, max_cookies: Optional[int] = None, max_cookies_per_domain: Optional[int] = None) -> None:
        if max_cookies is not None:
            self.max_cookies = max_cookies
        if max_cookies_per_domain is not None:
            self.max_cookies_per_domain = max_cookies_per_domain

    @classmethod
    def from_limits(cls, limits: Limits) -> "CookieLimits":
        """The jar ceilings a full :class:`Limits` carries."""
        return cls(limits.max_cookies, limits.max_cookies_per_domain)

    @classmethod
    def into(cls, limits: Union["CookieLimits", Limits]) -> "CookieLimits":
        """``limits`` as :class:`CookieLimits`: the crate's ``impl Into<CookieLimits>``."""
        if isinstance(limits, Limits):
            return cls.from_limits(limits)
        if isinstance(limits, CookieLimits):
            return limits
        raise InvalidError(f"{type(limits).__name__} is neither CookieLimits nor Limits")

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CookieLimits):
            return NotImplemented
        return (self.max_cookies, self.max_cookies_per_domain) == (other.max_cookies, other.max_cookies_per_domain)

    def __repr__(self) -> str:
        return f"CookieLimits({self.max_cookies}, {self.max_cookies_per_domain})"

class StoredCookie:
    """A cookie as a :class:`CookieJar` holds it.

    ``expires_in`` is how many seconds are left before it expires, or ``None``
    when it lasts the session.
    """

    name: str
    value: str
    domain: str
    host_only: bool
    path: str
    secure: bool
    expires_in: Optional[float]

    @classmethod
    def path_matches(cls, target: Union[str, bytes], cookie_path: Union[str, bytes]) -> bool:
        """Whether a cookie's ``Path`` covers a request target."""
        encoded_target, encoded_path = ffi.Library.encoded(target), ffi.Library.encoded(cookie_path)
        return bool(library.soyokaze_cookie_path_matches(encoded_target, len(encoded_target), encoded_path, len(encoded_path)))

    @classmethod
    def default_path(cls, target: Union[str, bytes]) -> str:
        """The ``Path`` a cookie takes when the attribute is absent."""
        encoded = ffi.Library.encoded(target)
        return library.soyokaze_cookie_default_path(encoded, len(encoded)).take().decode()

    def __init__(self, name: str, value: str, domain: str, host_only: bool, path: str, secure: bool, expires_in: Optional[float]) -> None:
        self.name = name
        self.value = value
        self.domain = domain
        self.host_only = host_only
        self.path = path
        self.secure = secure
        self.expires_in = expires_in

    def __repr__(self) -> str:
        return f"StoredCookie({self.name!r}, {self.value!r}, domain={self.domain!r}, path={self.path!r})"

class Cookie(Serialized):
    """The contents of a ``Cookie`` field: the pairs a client sends back."""

    handle: Optional[int]

    @classmethod
    def is_separator(cls, byte: int) -> bool:
        """Whether an octet separates pairs rather than belonging to one."""
        return bool(library.soyokaze_cookie_is_separator(byte))

    def __init__(self, handle: Optional[int] = None) -> None:
        """An empty set of pairs, or a wrapper around an existing handle."""
        self.handle = handle if handle is not None else library.soyokaze_cookie_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_cookie_free(self.handle)
            self.handle = None

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> "Cookie":
        """Reads a ``Cookie`` field value.

        Parsing never fails — a malformed field yields whatever pairs could
        be read from it.
        """
        encoded = ffi.Library.encoded(value)
        handle: Optional[int] = library.soyokaze_cookie_parse(encoded, len(encoded))
        if not handle:
            raise InvalidError("the value was refused")
        return cls(handle=handle)

    @classmethod
    def parse_bytes(cls, value: bytes) -> "Cookie":
        """:meth:`parse` for a field value as it arrived, which need not be UTF-8.

        A pair that is not UTF-8 is skipped, and the others are still read.
        """
        octets = ffi.Library.octets(value)
        return cls(handle=library.soyokaze_cookie_parse_bytes(octets, len(octets)))

    def pairs(self) -> List[Tuple[str, str]]:
        """The name and value pairs, in the order they were sent."""
        count: int = library.soyokaze_cookie_count(self.handle)
        return [
            (library.soyokaze_cookie_name(self.handle, index).text() or "", library.soyokaze_cookie_value(self.handle, index).text() or "")
            for index in range(count)
        ]

    def get(self, name: Union[str, bytes]) -> Optional[str]:
        """The value stored under this exact name, or ``None``."""
        encoded = ffi.Library.encoded(name)
        return library.soyokaze_cookie_get(self.handle, encoded, len(encoded)).text()

    def append(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """Adds a pair at the end."""
        encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        if not library.soyokaze_cookie_append(self.handle, encoded_name, len(encoded_name), encoded_value, len(encoded_value)):
            raise InvalidError("the pair was refused")

    def build(self) -> str:
        """Writes the pairs back out as a ``Cookie`` field value."""
        return library.soyokaze_cookie_build(self.handle).take().decode()

    def __repr__(self) -> str:
        return f"Cookie({self.build()!r})"

class SetCookie(Serialized):
    """One ``Set-Cookie`` field: the cookie a server asks a client to keep."""

    handle: Optional[int]

    def __init__(self, name: Union[str, bytes], value: Union[str, bytes]) -> None:
        """A cookie named ``name`` holding ``value``, with no attributes set."""
        encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
        handle: Optional[int] = library.soyokaze_setcookie_new(encoded_name, len(encoded_name), encoded_value, len(encoded_value))
        if not handle:
            raise InvalidError("the name or value was refused")
        self.handle = handle

    @classmethod
    def adopt(cls, handle: int) -> "SetCookie":
        """A wrapper taking ownership of a ``soyokaze_setcookie_t`` handle."""
        cookie = cls.__new__(cls)
        cookie.handle = handle
        return cookie

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_setcookie_free(self.handle)
            self.handle = None

    @classmethod
    def parse(cls, value: Union[str, bytes]) -> "SetCookie":
        """Reads a ``Set-Cookie`` field value."""
        handle = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(value)
        Error.raise_for(library.soyokaze_setcookie_parse(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle.value or 0)

    @classmethod
    def refused(cls, accepted: bool, what: str) -> None:
        """Raises :class:`InvalidError` when a setter refused its value."""
        if not accepted:
            raise InvalidError(f"the {what} was refused")

    @property
    def name(self) -> str:
        """The cookie name, which must be a token."""
        return library.soyokaze_setcookie_name(self.handle).text() or ""

    @property
    def value(self) -> str:
        """The cookie value."""
        return library.soyokaze_setcookie_value(self.handle).text() or ""

    @value.setter
    def value(self, value: Union[str, bytes]) -> None:
        encoded = ffi.Library.encoded(value)
        self.refused(library.soyokaze_setcookie_set_value(self.handle, encoded, len(encoded)), "value")

    @property
    def expires(self) -> Optional[str]:
        """The ``Expires`` attribute, kept verbatim, or ``None``."""
        return library.soyokaze_setcookie_expires(self.handle).text()

    @expires.setter
    def expires(self, value: Optional[Union[str, bytes]]) -> None:
        encoded = None if value is None else ffi.Library.encoded(value)
        self.refused(library.soyokaze_setcookie_set_expires(self.handle, encoded, 0 if encoded is None else len(encoded)), "Expires attribute")

    @property
    def max_age(self) -> Optional[int]:
        """The ``Max-Age`` attribute in seconds, or ``None``."""
        out = ctypes.c_int64()
        if not library.soyokaze_setcookie_max_age(self.handle, ctypes.byref(out)):
            return None
        return out.value

    @max_age.setter
    def max_age(self, value: Optional[int]) -> None:
        self.refused(library.soyokaze_setcookie_set_max_age(self.handle, value is not None, value if value is not None else 0), "Max-Age attribute")

    @property
    def domain(self) -> Optional[str]:
        """The ``Domain`` attribute, or ``None`` when the cookie is host-only."""
        return library.soyokaze_setcookie_domain(self.handle).text()

    @domain.setter
    def domain(self, value: Optional[Union[str, bytes]]) -> None:
        encoded = None if value is None else ffi.Library.encoded(value)
        self.refused(library.soyokaze_setcookie_set_domain(self.handle, encoded, 0 if encoded is None else len(encoded)), "Domain attribute")

    @property
    def path(self) -> Optional[str]:
        """The ``Path`` attribute, or ``None`` when the default path applies."""
        return library.soyokaze_setcookie_path(self.handle).text()

    @path.setter
    def path(self, value: Optional[Union[str, bytes]]) -> None:
        encoded = None if value is None else ffi.Library.encoded(value)
        self.refused(library.soyokaze_setcookie_set_path(self.handle, encoded, 0 if encoded is None else len(encoded)), "Path attribute")

    @property
    def secure(self) -> bool:
        """The ``Secure`` attribute, which confines the cookie to secure transports."""
        return bool(library.soyokaze_setcookie_secure(self.handle))

    @secure.setter
    def secure(self, value: bool) -> None:
        self.refused(library.soyokaze_setcookie_set_secure(self.handle, value), "Secure attribute")

    @property
    def http_only(self) -> bool:
        """The ``HttpOnly`` attribute, which hides the cookie from scripts."""
        return bool(library.soyokaze_setcookie_httponly(self.handle))

    @http_only.setter
    def http_only(self, value: bool) -> None:
        self.refused(library.soyokaze_setcookie_set_httponly(self.handle, value), "HttpOnly attribute")

    @property
    def same_site(self) -> Optional[SameSite]:
        """The ``SameSite`` attribute, or ``None``."""
        code: int = library.soyokaze_setcookie_samesite(self.handle)
        return None if code < 0 else SameSite(code)

    @same_site.setter
    def same_site(self, value: Optional[SameSite]) -> None:
        self.refused(library.soyokaze_setcookie_set_samesite(self.handle, -1 if value is None else int(SameSite(value))), "SameSite attribute")

    def expired(self) -> "SetCookie":
        """The same cookie, turned into one that tells the client to drop it.

        The value is emptied and ``Max-Age=0`` replaces any lifetime. The
        name, domain and path are kept, since they have to match those the
        cookie was stored under for the deletion to reach it (RFC 6265bis
        §5.7). ``self`` is left as it is.
        """
        cookie = SetCookie(self.name, "")
        cookie.max_age = 0
        cookie.domain = self.domain
        cookie.path = self.path
        cookie.secure = self.secure
        cookie.http_only = self.http_only
        cookie.same_site = self.same_site
        return cookie

    def build(self) -> str:
        """Writes the cookie out as a ``Set-Cookie`` field value."""
        out = ffi.Buffer()
        error = Error.out()
        Error.raise_for(library.soyokaze_setcookie_build(self.handle, ctypes.byref(out), ctypes.byref(error)), error)
        return out.take().decode()

    def __repr__(self) -> str:
        return f"SetCookie({self.name!r})"

class BundledSuffixes:
    """The copy of the Public Suffix List built into the library, which a
    :class:`CookieJar` uses by default.

    :attr:`DATE` and :attr:`SOURCE` say which copy it is; the list goes
    stale, so a caller that keeps a fresher copy hands it to
    :meth:`CookieJar.set_public_suffixes`. Built without the list (the
    crate's ``psl`` feature), :attr:`AVAILABLE` is false, the strings are
    empty, and the rules are the list's default ``*`` alone.
    """

    SOURCE: str = library.soyokaze_bundled_suffixes_source().text() or ""
    """Where the list was taken from."""

    DATE: str = library.soyokaze_bundled_suffixes_date().text() or ""
    """The date of the copy."""

    SHA256: str = library.soyokaze_bundled_suffixes_sha256().text() or ""
    """The SHA-256 of the copy, in lowercase hex."""

    AVAILABLE: bool = bool(library.soyokaze_bundled_suffixes_available())
    """Whether the library was built with the list."""

    @classmethod
    def public_suffix(cls, domain: str) -> str:
        """The public suffix of ``domain`` (lowercase, no dots around it) by
        the built-in rules: the rightmost labels the list makes a suffix."""
        encoded = ffi.Library.encoded(domain)
        suffix: Optional[bytes] = library.soyokaze_bundled_suffixes_public_suffix(encoded, len(encoded)).bytes()
        if suffix is None:
            raise InvalidError("the domain is not UTF-8")
        return suffix.decode()

    @classmethod
    def is_public_suffix(cls, domain: str) -> bool:
        """Whether ``domain`` (lowercase, no dots around it) is itself a
        public suffix by the built-in rules."""
        encoded = ffi.Library.encoded(domain)
        return bool(library.soyokaze_bundled_suffixes_is_public_suffix(encoded, len(encoded)))

class CookieJar:
    """A client-side cookie store.

    The jar reads the clock itself, so lifetimes count from the moment a
    cookie is learned. A :class:`Client` keeps its own jar; this standalone
    one is for driving the exchange by hand.

    :class:`Client`: soyokaze.client.Client
    """

    owned: bool
    owner: Optional["Client"]
    handle: Optional[int]

    def __init__(self, limits: Optional[Union[CookieLimits, Limits]] = None, handle: Optional[int] = None, owner: Optional["Client"] = None) -> None:
        """An empty jar bounded by ``limits``, or a view of one already built.

        ``limits`` is a :class:`CookieLimits` or a full :class:`Limits`, whose
        cookie ceilings are the ones read, as the crate's ``with_limits``
        takes ``impl Into<CookieLimits>``; ``None`` keeps the defaults.

        A jar reached through :attr:`Client.jar <soyokaze.api.client.Client.jar>`
        belongs to that client: it is borrowed rather than owned. ``owner`` is
        that client, held here so the jar cannot outlive what it points into.
        """
        self.owned = handle is None
        self.owner = owner
        if handle is not None:
            self.handle = handle
            return

        struct: Optional[ffi.Limits] = None
        if limits is not None:
            ceilings = CookieLimits.into(limits)
            struct = Limits(max_cookies=ceilings.max_cookies, max_cookies_per_domain=ceilings.max_cookies_per_domain).build()
        self.handle = library.soyokaze_cookiejar_new(Limits.pointer(struct))

    def __del__(self) -> None:
        if getattr(self, "owned", False) and getattr(self, "handle", None):
            library.soyokaze_cookiejar_free(self.handle)
        self.handle = None

    @property
    def limits(self) -> CookieLimits:
        """What this jar may hold."""
        return CookieLimits(
            library.soyokaze_cookiejar_max_cookies(self.handle),
            library.soyokaze_cookiejar_max_cookies_per_domain(self.handle),
        )

    def entries(self) -> List[StoredCookie]:
        """Every cookie the jar is holding, as :class:`StoredCookie` values."""
        stored: List[StoredCookie] = []

        for index in range(library.soyokaze_cookiejar_count(self.handle)):
            entry, storage = ffi.StoredCookie(), ffi.Buffer()
            if not library.soyokaze_cookiejar_entry(self.handle, index, ctypes.byref(entry), ctypes.byref(storage)):
                break

            stored.append(StoredCookie(
                entry.name.text() or "",
                entry.value.text() or "",
                entry.domain.text() or "",
                bool(entry.host_only),
                entry.path.text() or "",
                bool(entry.secure),
                None if entry.expires_in < 0 else entry.expires_in,
            ))
            storage.take()

        return stored

    def __len__(self) -> int:
        return int(library.soyokaze_cookiejar_count(self.handle))

    def learn(self, url: URL, values: Sequence[Union[str, bytes]]) -> None:
        """Takes in the ``Set-Cookie`` values a response for ``url`` carried.

        Values that do not parse are skipped rather than failing the batch.
        """
        slices = [ffi.Slice.of(ffi.Library.encoded(value)) for value in values]
        array: Any = (ffi.Slice * len(slices))(*slices)
        if not library.soyokaze_cookiejar_learn(self.handle, url.handle, array, len(slices)):
            raise InvalidError("the values were refused")

    def cookie(self, url: URL) -> Optional[str]:
        """The ``Cookie`` field value for a request to ``url``, or ``None``."""
        octets: Optional[bytes] = library.soyokaze_cookiejar_cookie(self.handle, url.handle).taken()
        return None if octets is None else octets.decode()

    def prune(self) -> None:
        """Drops every cookie that has expired."""
        library.soyokaze_cookiejar_prune(self.handle)

    def set_public_suffixes(self, text: Union[str, bytes]) -> None:
        """Refuses ``Domain`` attributes the given Public Suffix List names.

        ``text`` is the list in its own format (https://publicsuffix.org/list/).
        A jar starts with :class:`BundledSuffixes`, which goes stale; this
        replaces it with a fresher copy. A cookie whose
        ``Domain`` is a public suffix is ignored, unless it is the host that
        set it, which then gets a host-only cookie (RFC 6265 §5.3 step 5).
        Cookies already stored are kept.
        """
        octets = ffi.Library.encoded(text)
        if not library.soyokaze_cookiejar_set_public_suffixes(self.handle, octets, len(octets)):
            raise InvalidError("the list is not UTF-8")

    def load_public_suffixes(self, path: Union[str, "os.PathLike[str]"]) -> None:
        """:meth:`set_public_suffixes` with the list read from a file."""
        with open(path, "rb") as file:
            self.set_public_suffixes(file.read())

    def is_public_suffix(self, domain: str) -> bool:
        """Whether the jar takes ``domain`` (lowercase, no dots around it)
        for a public suffix."""
        octets = ffi.Library.encoded(domain)
        return bool(library.soyokaze_cookiejar_is_public_suffix(self.handle, octets, len(octets)))
