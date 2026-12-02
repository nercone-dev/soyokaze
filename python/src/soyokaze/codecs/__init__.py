"""Encoders and decoders, each a standalone library for one format.

Each module wraps its namesake in the crate's ``codecs``: :mod:`huffman`,
:mod:`hpack` and :mod:`qpack` are the field compression formats, over the
field vocabulary in :mod:`fields`; :mod:`compression` holds the content codings
a body is carried in; and :mod:`base64` is the text encoding the WebSocket
handshake uses.
"""

from . import base64, compression, fields, hpack, huffman, qpack
