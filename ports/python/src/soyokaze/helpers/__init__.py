"""Small general-purpose pieces the rest of the package leans on.

Each module wraps its namesake in the crate's ``helpers``: :mod:`text` is the
string type fields are held in, :mod:`scan` searches and checks octets,
:mod:`sync` holds locking and deadline utilities, and :mod:`sha1` is the digest
the WebSocket handshake needs.
"""

from . import scan, sha1, sync, text
