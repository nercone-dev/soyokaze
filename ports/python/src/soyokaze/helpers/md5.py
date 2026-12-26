"""MD5 (RFC 1321).

Provided because HTTP Digest authentication still names it; it is not
collision resistant and is no hash to build anything new on. :meth:`MD5.digest`
hashes an input in one call, and :class:`MD5` is the same hash driven a block
at a time.
"""

import ctypes

from typing import Optional, Tuple, Union

from .. import ffi
from ..ffi import library
from ..runtime import Serialized

BLOCK_SIZE: int = library.soyokaze_md5_block_size()
"""How many octets one compression block holds."""

DIGEST_SIZE: int = library.soyokaze_md5_digest_size()
"""How many octets a digest is."""

INITIAL_STATE: Tuple[int, ...] = tuple(library.soyokaze_md5_initial_state()[index] for index in range(4))
"""The four words the state starts at."""

CONSTANTS: Tuple[int, ...] = tuple(library.soyokaze_md5_constants()[index] for index in range(64))
"""The 64 round constants."""

class MD5(Serialized):
    """An MD5 hash with nothing fed in yet."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_md5_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_md5_free(self.handle)
            self.handle = None

    @staticmethod
    def digest(input: Union[str, bytes]) -> bytes:
        """The MD5 digest of ``input`` in one call. Always 16 octets."""
        data = ffi.Library.encoded(input)
        return library.soyokaze_md5(data, len(data)).take()

    def update(self, input: Union[str, bytes]) -> None:
        """Feeds octets in."""
        data = ffi.Library.encoded(input)
        library.soyokaze_md5_update(self.handle, data, len(data))

    def compress(self, block: Union[str, bytes]) -> None:
        """Runs one :data:`BLOCK_SIZE` block through the state.

        The octets are not counted towards the length the padding carries, so
        a caller driving the hash by hand counts them itself; :meth:`update` is
        what an ordinary caller wants.
        """
        encoded = ffi.Library.encoded(block)
        library.soyokaze_md5_compress(self.handle, encoded, len(encoded))

    def finish(self) -> bytes:
        """The digest, releasing the hash as it is read. Always 16 octets."""
        handle, self.handle = self.handle, None
        out = ffi.Buffer()
        library.soyokaze_md5_finish(handle, ctypes.byref(out))
        return out.take()
