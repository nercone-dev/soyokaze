"""Encoders and decoders, each a standalone library for one format.

Each module wraps its namesake in the crate's ``codecs``: :mod:`huffman`,
:mod:`hpack` and :mod:`qpack` are the field compression formats, over the
field vocabulary in :mod:`fields`; :mod:`compression` holds the content codings
a body is carried in; :mod:`base64` is the text encoding the WebSocket
handshake uses; and :mod:`date` is the calendar and the ``HTTP-date``.
"""

from . import base64, compression, date, fields, hpack, huffman, qpack
