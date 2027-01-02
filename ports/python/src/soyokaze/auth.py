"""HTTP authentication, the client's side: reading challenges and answering
them with the Basic (RFC 7617) and Digest (RFC 7616) schemes.

Mirrors the crate's ``auth`` module. :meth:`Challenge.parse_all` reads a
``WWW-Authenticate`` or ``Proxy-Authenticate`` value into its challenges, and
:meth:`Challenge.preferred` picks the strongest one this library can answer. A
Basic challenge is answered by :meth:`Credentials.basic`; a Digest one is read
by :meth:`Digest.from_challenge` and answered by :meth:`Digest.authorization`.
Each answer is the whole value of an ``Authorization`` or
``Proxy-Authorization`` field.

Which challenge to answer, and whether to send Basic credentials over a
connection that is not encrypted, is the caller's decision.
"""

import ctypes

from typing import Any, List, Optional, Sequence, Tuple, Union

from . import ffi
from .errors import Error, InvalidError
from .ffi import library
from .helpers.text import Token

class Challenge:
    """One challenge of a ``WWW-Authenticate`` or ``Proxy-Authenticate``
    field (RFC 9110 §11.3): a scheme with either a ``token68`` or a list of
    parameters.

    A challenge is a plain value, as the crate's is a struct of public
    fields; :meth:`parse_all` lowercases the scheme and the parameter names,
    and one built by hand keeps them as given.
    """

    MAX_CHALLENGES: int = library.soyokaze_challenge_max_challenges()
    """The most challenges :meth:`parse_all` reads from one field value."""

    MAX_PARAMS: int = library.soyokaze_challenge_max_params()
    """The most parameters one challenge may carry."""

    scheme: str
    token68: Optional[str]
    params: List[Tuple[str, str]]

    def __init__(self, scheme: str, token68: Optional[str] = None, params: Sequence[Tuple[str, str]] = ()) -> None:
        if not isinstance(scheme, str):
            raise TypeError(f"scheme must be str, not {type(scheme).__name__}")
        self.scheme = scheme
        self.token68 = token68
        self.params = [(str(name), str(value)) for name, value in params]

    @classmethod
    def adopt(cls, handle: int) -> "Challenge":
        """The value a ``soyokaze_challenge_t`` holds, freeing the handle."""
        try:
            count: int = library.soyokaze_challenge_param_count(handle)
            params = [
                (library.soyokaze_challenge_param_name(handle, index).text() or "", library.soyokaze_challenge_param_value(handle, index).text() or "")
                for index in range(count)
            ]
            return cls(library.soyokaze_challenge_scheme(handle).text() or "", library.soyokaze_challenge_token68(handle).text(), params)
        finally:
            library.soyokaze_challenge_free(handle)

    def build(self) -> int:
        """A ``soyokaze_challenge_t`` holding this value, owned by the caller
        and freed with ``soyokaze_challenge_free``."""
        scheme = ffi.Library.encoded(self.scheme)
        token68 = None if self.token68 is None else ffi.Library.encoded(self.token68)
        handle: Optional[int] = library.soyokaze_challenge_new(scheme, len(scheme), token68, 0 if token68 is None else len(token68))
        if not handle:
            raise InvalidError("the challenge was refused")
        try:
            for name, value in self.params:
                encoded_name, encoded_value = ffi.Library.encoded(name), ffi.Library.encoded(value)
                if not library.soyokaze_challenge_append_param(handle, encoded_name, len(encoded_name), encoded_value, len(encoded_value)):
                    raise InvalidError("a parameter was refused")
        except BaseException:
            library.soyokaze_challenge_free(handle)
            raise
        return handle

    @classmethod
    def parse_all(cls, value: Union[str, bytes]) -> List["Challenge"]:
        """Every challenge in a ``WWW-Authenticate`` or ``Proxy-Authenticate``
        field value (RFC 9110 §11.6.1, §11.7.1).

        A malformed challenge is left out and reading goes on at the next
        comma, so one bad challenge does not hide the others; at most
        :attr:`MAX_CHALLENGES` are returned. Several field lines are read by
        calling this on each, or on their values joined with commas.
        """
        encoded = ffi.Library.encoded(value)
        handle: Optional[int] = library.soyokaze_challenges_parse(encoded, len(encoded))
        if not handle:
            raise InvalidError("the value is not UTF-8")
        try:
            count: int = library.soyokaze_challenges_count(handle)
            return [cls.adopt(library.soyokaze_challenges_get(handle, index)) for index in range(count)]
        finally:
            library.soyokaze_challenges_free(handle)

    @classmethod
    def preferred(cls, challenges: Sequence["Challenge"]) -> Optional["Challenge"]:
        """The challenge this library answers most strongly: a Digest
        challenge with SHA-256 or SHA-256-sess, then one with MD5 or
        MD5-sess, then Basic. Among equals the first is taken (RFC 7616 §3.7).

        Digest challenges :meth:`Digest.from_challenge` refuses, and other
        schemes, are passed over. ``None`` when nothing is left.
        """
        handles: List[int] = []
        try:
            for challenge in challenges:
                handles.append(challenge.build())
            # Any: a ctypes array type is built at run time.
            array: Any = (ctypes.c_void_p * max(len(handles), 1))(*handles)
            index = ctypes.c_size_t()
            if not library.soyokaze_challenge_preferred(array, len(handles), ctypes.byref(index)):
                return None
            return challenges[index.value]
        finally:
            for handle in handles:
                library.soyokaze_challenge_free(handle)

    def param(self, name: str) -> Optional[str]:
        """The value of the parameter ``name``, compared case-insensitively."""
        handle = self.build()
        try:
            encoded = ffi.Library.encoded(name)
            return library.soyokaze_challenge_param(handle, encoded, len(encoded)).text()
        finally:
            library.soyokaze_challenge_free(handle)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Challenge):
            return NotImplemented
        return (self.scheme, self.token68, self.params) == (other.scheme, other.token68, other.params)

    def __repr__(self) -> str:
        return f"Challenge({self.scheme!r}, token68={self.token68!r}, params={self.params!r})"

class Credentials:
    """A user name and password, to answer a challenge with.

    The representation shows the user name only, so the password does not
    end up in a log.
    """

    username: str
    password: str

    def __init__(self, username: str, password: str) -> None:
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("username and password must be str")
        self.username = username
        self.password = password

    def build(self) -> int:
        """A ``soyokaze_credentials_t`` holding these, owned by the caller
        and freed with ``soyokaze_credentials_free``."""
        username, password = ffi.Library.encoded(self.username), ffi.Library.encoded(self.password)
        handle: Optional[int] = library.soyokaze_credentials_new(username, len(username), password, len(password))
        if not handle:
            raise InvalidError("the credentials were refused")
        return handle

    def basic(self) -> str:
        """The whole ``Authorization`` value for the Basic scheme (RFC 7617
        §2): ``Basic`` and the Base64 of the UTF-8 user name, a colon and the
        password.

        Raises :class:`InvalidError` when the user name holds a colon, or
        either holds a control character.
        """
        handle = self.build()
        try:
            out = ffi.Buffer()
            error = Error.out()
            Error.raise_for(library.soyokaze_credentials_basic(handle, ctypes.byref(out), ctypes.byref(error)), error)
            return out.take().decode()
        finally:
            library.soyokaze_credentials_free(handle)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Credentials):
            return NotImplemented
        return (self.username, self.password) == (other.username, other.password)

    def __repr__(self) -> str:
        return f"Credentials(username={self.username!r}, password='<hidden>')"

class DigestAlgorithm(Token):
    """The hash algorithms a Digest challenge can name (RFC 7616 §3.3,
    §6.1) that this library supports, as the C ABI numbers them."""

    MD5 = 0
    MD5_SESS = 1
    SHA256 = 2
    SHA256_SESS = 3

    def as_str(self) -> str:
        """The name the algorithm is written as (RFC 7616 §6.1)."""
        return library.soyokaze_digest_algorithm_name(int(self)).text() or ""

    @classmethod
    def parse(cls, name: Union[str, bytes]) -> Optional["DigestAlgorithm"]:
        """The algorithm an ``algorithm`` parameter names, compared
        case-insensitively, or ``None`` for one this library does not
        support (``SHA-512-256`` among them)."""
        encoded = ffi.Library.encoded(name)
        algorithm: int = library.soyokaze_digest_algorithm_parse(encoded, len(encoded))
        return None if algorithm < 0 else cls(algorithm)

    def is_session(self) -> bool:
        """Whether this is a session variant, whose A1 mixes in the nonce and
        cnonce (RFC 7616 §3.4.2)."""
        return bool(library.soyokaze_digest_algorithm_is_session(int(self)))

    def strength(self) -> int:
        """How strong the underlying hash is, higher being stronger."""
        return int(library.soyokaze_digest_algorithm_strength(int(self)))

    def digest(self, parts: Sequence[Union[str, bytes]]) -> str:
        """``H(data)`` of RFC 7616 §3.3 in lowercase hex, where ``data`` is
        ``parts`` joined by colons."""
        slices = [ffi.Slice.of(ffi.Library.encoded(part)) for part in parts]
        # Any: a ctypes array type is built at run time.
        array: Any = (ffi.Slice * max(len(slices), 1))(*slices)
        return library.soyokaze_digest_algorithm_digest(int(self), array, len(slices)).take().decode()

class Digest:
    """A Digest challenge (RFC 7616 §3.3), read and checked by
    :meth:`from_challenge`."""

    CNONCE_SIZE: int = library.soyokaze_digest_cnonce_size()
    """How many random octets :meth:`cnonce` draws."""

    handle: Optional[int]

    def __init__(self, handle: int) -> None:
        """A wrapper taking ownership of a ``soyokaze_digest_t`` handle; use
        :meth:`from_challenge` to read one."""
        self.handle = handle

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_digest_free(self.handle)
            self.handle = None

    @classmethod
    def from_challenge(cls, challenge: Challenge) -> "Digest":
        """Reads a Digest challenge.

        A challenge without ``algorithm`` is MD5 (RFC 7616 §3.3), and ``qop``
        values this library does not know are ignored. Raises
        :class:`InvalidError` when the challenge is not for the Digest
        scheme, and :class:`ProtocolError <soyokaze.errors.ProtocolError>`
        when it carries a ``token68``, lacks ``realm`` or ``nonce``, names an
        algorithm this library does not support, offers ``qop`` without
        ``auth``, or names a ``-sess`` algorithm without ``qop``.
        """
        built = challenge.build()
        try:
            handle = ctypes.c_void_p()
            error = Error.out()
            Error.raise_for(library.soyokaze_digest_from_challenge(built, ctypes.byref(handle), ctypes.byref(error)), error)
            return cls(handle.value or 0)
        finally:
            library.soyokaze_challenge_free(built)

    @property
    def realm(self) -> str:
        """The protection space the credentials are for."""
        return library.soyokaze_digest_realm(self.handle).text() or ""

    @property
    def nonce(self) -> str:
        """The server's nonce."""
        return library.soyokaze_digest_nonce(self.handle).text() or ""

    @property
    def opaque(self) -> Optional[str]:
        """The value the server wants back unchanged, if it sent one."""
        return library.soyokaze_digest_opaque(self.handle).text()

    @property
    def algorithm(self) -> DigestAlgorithm:
        """The hash algorithm."""
        return DigestAlgorithm(library.soyokaze_digest_algorithm(self.handle))

    @property
    def qop(self) -> List[str]:
        """The ``qop`` values the server offered, lowercased; empty when it
        offered none (RFC 2069)."""
        count: int = library.soyokaze_digest_qop_count(self.handle)
        return [library.soyokaze_digest_qop(self.handle, index).text() or "" for index in range(count)]

    @property
    def userhash(self) -> bool:
        """Whether the server asks for the user name to be hashed."""
        return bool(library.soyokaze_digest_userhash(self.handle))

    @property
    def stale(self) -> bool:
        """Whether the server says the previous nonce was stale."""
        return bool(library.soyokaze_digest_stale(self.handle))

    @property
    def charset(self) -> Optional[str]:
        """The ``charset`` the server named, if any."""
        return library.soyokaze_digest_charset(self.handle).text()

    def authorization(self, credentials: Credentials, method: str, uri: str, nc: int, cnonce: str) -> str:
        """The whole ``Authorization`` value answering this challenge for a
        request of ``method`` to ``uri`` (RFC 7616 §3.4).

        ``nc`` is how many requests, this one included, have been sent with
        this nonce, starting at 1; ``cnonce`` comes from :meth:`cnonce`. Both
        are used only when the server offered ``qop``. Raises
        :class:`InvalidError` for what the crate refuses: a method that is
        not a token, a control character, ``nc`` of zero or a bad ``cnonce``
        while ``qop`` is in use.
        """
        if not 0 <= nc <= 0xFFFFFFFF:
            raise InvalidError("the nonce count is a 32-bit number")
        built = credentials.build()
        try:
            encoded_method, encoded_uri, encoded_cnonce = ffi.Library.encoded(method), ffi.Library.encoded(uri), ffi.Library.encoded(cnonce)
            out = ffi.Buffer()
            error = Error.out()
            Error.raise_for(
                library.soyokaze_digest_authorization(
                    self.handle, built,
                    encoded_method, len(encoded_method),
                    encoded_uri, len(encoded_uri),
                    nc,
                    encoded_cnonce, len(encoded_cnonce),
                    ctypes.byref(out), ctypes.byref(error),
                ),
                error,
            )
            return out.take().decode()
        finally:
            library.soyokaze_credentials_free(built)

    @classmethod
    def cnonce(cls) -> str:
        """A fresh client nonce: :attr:`CNONCE_SIZE` random octets in
        lowercase hex."""
        out = ffi.Buffer()
        error = Error.out()
        Error.raise_for(library.soyokaze_digest_cnonce(ctypes.byref(out), ctypes.byref(error)), error)
        return out.take().decode()

    def __repr__(self) -> str:
        return f"Digest(realm={self.realm!r}, algorithm={self.algorithm.as_str()!r}, qop={self.qop!r})"
