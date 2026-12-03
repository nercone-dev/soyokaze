"""Filling in the fields a message is expected to carry.

:class:`DateCache` keeps the ``Date`` field written for a whole second,
because a busy server stamps one on every response; writing and reading
dates is :mod:`soyokaze.codecs.date`'s.
:class:`ResponseFinalizer` and :class:`RequestFinalizer` are the two halves
that put the finishing fields on a message before it goes out — the same pair
as the crate's ``finalizer`` module. A connection runs both itself, so nothing
here needs calling for an ordinary exchange; it is here for a caller driving
one by hand.
"""

import ctypes

from typing import Optional

from . import ffi
from .codecs.date import HTTPDate
from .ffi import library
from .hsts import HSTSPolicy
from .types import Message, Role

class DateCache:
    """A handle on the per-thread HTTP date cache, as the crate's ``DateCache`` is.

    The cache itself is kept per thread by the library, so every handle
    reads the same one: :meth:`now` writes a date at most once per thread per
    second. Reading and writing dates is :mod:`soyokaze.codecs.date`'s.
    """

    def __init__(self) -> None:
        """A handle on this thread's cache: the crate's ``DateCache::new()``."""
        self.handle: Optional[int] = library.soyokaze_date_cache_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_date_cache_free(self.handle)
            self.handle = None

    @classmethod
    def format(cls, unix_seconds: int) -> str:
        """:meth:`HTTPDate.format <soyokaze.codecs.date.HTTPDate.format>`, for a caller that has a cache to hand."""
        return HTTPDate.format(unix_seconds)

    def now(self) -> str:
        """The current time as an HTTP date, written again only when the second has turned."""
        return library.soyokaze_date_cache_now(self.handle).take().decode()

class ResponseFinalizer:
    """What a server puts on a response before it goes out."""

    def __init__(self, hsts: Optional[HSTSPolicy]) -> None:
        """A finalizer that stamps ``hsts`` on secure responses, or none: the crate's ``ResponseFinalizer::new``."""
        self.hsts: Optional[HSTSPolicy] = hsts
        struct = None if hsts is None else ffi.HSTSPolicy(hsts.max_age, hsts.include_subdomains, hsts.preload)
        self.handle: Optional[int] = library.soyokaze_response_finalizer_new(None if struct is None else ctypes.byref(struct))

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_response_finalizer_free(self.handle)
            self.handle = None

    def finalize(self, role: Role, secure: bool, message: Message) -> None:
        """Puts the finishing fields on a message about to go out.

        Does nothing unless ``role`` answers requests and the message is a
        response.
        """
        library.soyokaze_response_finalizer_finalize(self.handle, int(role), secure, message.handle)

class RequestFinalizer:
    """What a client puts on a request before it goes out."""

    def __init__(self, authority: Optional[str]) -> None:
        """A finalizer that fills in ``authority``, or none: the crate's ``RequestFinalizer::new``."""
        encoded = None if authority is None else ffi.Library.encoded(authority)
        self.handle: Optional[int] = library.soyokaze_request_finalizer_new(encoded, 0 if encoded is None else len(encoded))

    @classmethod
    def adopt(cls, handle: int) -> "RequestFinalizer":
        """A wrapper taking ownership of a ``soyokaze_request_finalizer_t`` handle."""
        finalizer = cls.__new__(cls)
        finalizer.handle = handle
        return finalizer

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_request_finalizer_free(self.handle)
            self.handle = None

    @property
    def authority(self) -> Optional[str]:
        """The authority the finalizer fills in, or ``None``."""
        return library.soyokaze_request_finalizer_authority(self.handle).text()

    def finalize(self, role: Role, message: Message) -> None:
        """Puts the finishing fields on a request about to go out.

        Does nothing unless ``role`` sends requests and the message is a
        request.
        """
        library.soyokaze_request_finalizer_finalize(self.handle, int(role), message.handle)
