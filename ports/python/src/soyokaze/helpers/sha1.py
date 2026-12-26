"""SHA-1.

Provided because the WebSocket handshake needs it; it is not a
general-purpose hash to build anything new on. :meth:`SHA1.digest` hashes an input in
one call, and :class:`SHA1` is the same hash driven a block at a time.
"""

import ctypes

from typing import Optional, Tuple, Union

from .. import ffi
from ..ffi import library
from ..runtime import Serialized

BLOCK_SIZE: int = library.soyokaze_sha1_block_size()
"""How many octets one compression block holds."""

DIGEST_SIZE: int = library.soyokaze_sha1_digest_size()
"""How many octets a digest is."""

INITIAL_STATE: Tuple[int, ...] = tuple(library.soyokaze_sha1_initial_state()[index] for index in range(5))
"""The five words the state starts at."""

CONSTANTS: Tuple[int, ...] = tuple(library.soyokaze_sha1_constants()[index] for index in range(4))
"""The four round constants."""

class SHA1(Serialized):
    """A SHA-1 hash with nothing fed in yet."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_sha1_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_sha1_free(self.handle)
            self.handle = None

    @staticmethod
    def digest(input: Union[str, bytes]) -> bytes:
        """The SHA-1 digest of ``input`` in one call. Always 20 octets."""
        data = ffi.Library.encoded(input)
        return library.soyokaze_sha1(data, len(data)).take()

    def update(self, input: Union[str, bytes]) -> None:
        """Feeds octets in."""
        data = ffi.Library.encoded(input)
        library.soyokaze_sha1_update(self.handle, data, len(data))

    def compress(self, block: Union[str, bytes]) -> None:
        """Runs one :data:`BLOCK_SIZE` block through the state.

        The octets are not counted towards the length the padding carries, so
        a caller driving the hash by hand counts them itself; :meth:`update` is
        what an ordinary caller wants.
        """
        encoded = ffi.Library.encoded(block)
        library.soyokaze_sha1_compress(self.handle, encoded, len(encoded))

    def finish(self) -> bytes:
        """The digest, releasing the hash as it is read. Always 20 octets."""
        handle, self.handle = self.handle, None
        out = ffi.Buffer()
        library.soyokaze_sha1_finish(handle, ctypes.byref(out))
        return out.take()
