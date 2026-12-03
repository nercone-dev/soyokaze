"""Small general-purpose pieces the rest of the package leans on.

Each module wraps its namesake in the crate's ``helpers``: :mod:`octets` is
the byte string field values are held in, :mod:`text` the string type field
names are held in, :mod:`scan` searches and checks octets,
:mod:`sync` holds locking and deadline utilities, :mod:`sha1` is the digest
the WebSocket handshake needs, and :mod:`md5` and :mod:`sha256` are the
digests HTTP Digest authentication needs.
"""

from . import md5, octets, scan, sha1, sha256, sync, text
