"""SHA-256 (FIPS 180-4 §6.2).

:meth:`SHA256.digest` hashes an input in one call, and :class:`SHA256` is the same
hash driven a block at a time.
"""

import ctypes

from typing import Optional, Tuple, Union

from .. import ffi
from ..ffi import library
from ..runtime import Serialized

BLOCK_SIZE: int = library.soyokaze_sha256_block_size()
"""How many octets one compression block holds."""

DIGEST_SIZE: int = library.soyokaze_sha256_digest_size()
"""How many octets a digest is."""

INITIAL_STATE: Tuple[int, ...] = tuple(library.soyokaze_sha256_initial_state()[index] for index in range(8))
"""The eight words the state starts at."""

CONSTANTS: Tuple[int, ...] = tuple(library.soyokaze_sha256_constants()[index] for index in range(64))
"""The 64 round constants."""

class SHA256(Serialized):
    """A SHA-256 hash with nothing fed in yet."""

    handle: Optional[int]

    def __init__(self) -> None:
        self.handle = library.soyokaze_sha256_new()

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_sha256_free(self.handle)
            self.handle = None

    @staticmethod
    def digest(input: Union[str, bytes]) -> bytes:
        """The SHA-256 digest of ``input`` in one call. Always 32 octets."""
        data = ffi.Library.encoded(input)
        return library.soyokaze_sha256(data, len(data)).take()

    def update(self, input: Union[str, bytes]) -> None:
        """Feeds octets in."""
        data = ffi.Library.encoded(input)
        library.soyokaze_sha256_update(self.handle, data, len(data))

    def compress(self, block: Union[str, bytes]) -> None:
        """Runs one :data:`BLOCK_SIZE` block through the state.

        The octets are not counted towards the length the padding carries, so
        a caller driving the hash by hand counts them itself; :meth:`update` is
        what an ordinary caller wants.
        """
        encoded = ffi.Library.encoded(block)
        library.soyokaze_sha256_compress(self.handle, encoded, len(encoded))

    def finish(self) -> bytes:
        """The digest, releasing the hash as it is read. Always 32 octets."""
        handle, self.handle = self.handle, None
        out = ffi.Buffer()
        library.soyokaze_sha256_finish(handle, ctypes.byref(out))
        return out.take()
