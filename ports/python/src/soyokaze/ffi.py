"""The C ABI underneath the Python bindings.

Loads the shared library the crate builds as and declares every symbol it
exports, mirroring ``include/soyokaze.h``. The higher modules call through
:data:`library` exactly the way a C caller would, so the bindings exercise the
same surface the header promises.

The library is found through the ``SOYOKAZE_LIBRARY`` environment variable
alone when it is set; otherwise a copy shipped inside this package, then the
crate's own ``target`` directory when the package sits in the repository.
The system loader's search path is never used (see :meth:`Library.locate`).
"""

import ctypes
import os
import pathlib
import sys

from typing import Any, ClassVar, Dict, List, Optional, Sequence, Tuple, Union

from ctypes import CFUNCTYPE, POINTER, Structure, c_bool, c_char_p, c_double, c_float, c_int32, c_int64, c_size_t, c_ssize_t, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p

# Any, in every ``_fields_`` below: a field's type is a ctypes type — a
# simple type, a pointer type, an array type or a ``Structure`` subclass —
# and ctypes exposes no public base class that names them all as one type.

class Integer:
    """Whether a Python int fits the C integer type it is stored in.

    ctypes stores an int that does not fit modulo the type's width, without
    a word: a port of 70000 becomes 4464, and a limit of -1 becomes the
    largest one there is. Every value written to a struct (:class:`Record`) or
    passed to a call (:meth:`Library.checked`) is checked here first, so one
    out of range is refused rather than read as something else.
    """

    KINDS: ClassVar[Sequence[Any]] = (c_uint8, c_uint16, c_uint32, c_uint64, c_int32, c_int64, c_size_t, c_ssize_t)
    """The integer types the ABI uses. ``Any``: ctypes exposes no common type for them."""

    @classmethod
    def fits(cls, kind: Any, value: int) -> bool:
        """Whether ``value`` is within the range of the ctypes integer ``kind``.

        ``kind`` is a ctypes type, ``Any`` because ctypes exposes no common
        type for its integer types.
        """
        return cls.lowest(kind) <= value <= cls.highest(kind)

    @classmethod
    def lowest(cls, kind: Any) -> int:
        """The least value ``kind`` holds."""
        if kind is c_bool or kind(-1).value != -1:
            return 0
        return -(1 << (8 * ctypes.sizeof(kind) - 1))

    @classmethod
    def highest(cls, kind: Any) -> int:
        """The greatest value ``kind`` holds."""
        if kind is c_bool:
            return 1
        return int(kind(-1).value) if cls.lowest(kind) == 0 else -cls.lowest(kind) - 1

    @classmethod
    def check(cls, kind: Any, value: object, what: str) -> None:
        """Raises :class:`InvalidError <soyokaze.errors.InvalidError>` for an
        int that ``kind`` cannot hold; anything but an int is left for ctypes
        to take or refuse."""
        if isinstance(value, int) and not cls.fits(kind, value):
            # Imported here: that module loads this one.
            from .errors import InvalidError

            raise InvalidError(f"{what} = {value} is out of range")

class Record(Structure):
    """A struct of the ABI, whose integer fields refuse a value they cannot
    hold; see :class:`Integer`."""

    # Any: as in ``Integer.KINDS``.
    integers: ClassVar[Dict[str, Any]] = {}
    """The integer fields and their types."""

    def __init_subclass__(cls, **options: Any) -> None:
        # Any: ``options`` are whatever class keywords ctypes takes.
        super().__init_subclass__(**options)
        cls.integers = {field[0]: field[1] for field in cls._fields_ if field[1] in Integer.KINDS}

    def __setattr__(self, name: str, value: object) -> None:
        kind = self.integers.get(name)
        if kind is not None:
            Integer.check(kind, value, name)
        super().__setattr__(name, value)

class Slice(Record):
    """A borrowed view of octets: ``soyokaze_slice_t``.

    A ``data`` of null means the value was absent, which is how a lookup that
    found nothing is told apart from one that found an empty value.
    """

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("data", POINTER(c_uint8)), ("len", c_size_t)]

    keepalive: "Optional[ctypes.Array[c_uint8]]"
    """The copy the slice points into, kept alive as long as the slice is."""

    @classmethod
    def of(cls, octets: Optional[Union[bytes, bytearray]]) -> "Slice":
        """A slice viewing a copy of ``octets``, or the absent slice for ``None``.

        An empty value still points somewhere: a null pointer is what absent
        means, so an empty value is given a one-octet copy to point into and a
        length of zero.
        """
        if octets is None:
            view = cls(None, 0)
            view.keepalive = None
            return view
        array = (c_uint8 * max(len(octets), 1)).from_buffer_copy(octets.ljust(1, b"\0"))
        view = cls(ctypes.cast(array, POINTER(c_uint8)), len(octets))
        view.keepalive = array
        return view

    def bytes(self) -> Optional[bytes]:
        """The octets, or ``None`` when the value was absent."""
        if not self.data:
            return None
        return ctypes.string_at(self.data, self.len)

    def text(self) -> Optional[str]:
        """The octets as text, or ``None`` when the value was absent."""
        octets = self.bytes()
        return None if octets is None else octets.decode()

class Buffer(Record):
    """Octets owned by the caller: ``soyokaze_buffer_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("data", POINTER(c_uint8)), ("len", c_size_t), ("capacity", c_size_t)]

    data: Any
    """The octets; a null pointer for none. Any: a ``POINTER`` instance has no type to annotate with."""
    len: int
    """How many octets there are."""

    def take(self) -> bytes:
        """The octets held here, releasing the buffer as they are read."""
        octets = ctypes.string_at(self.data, self.len) if self.data else b""
        library.soyokaze_buffer_free(self)
        # The octets are gone: a second take, or a free by anyone else, must
        # find an empty buffer rather than free the same allocation again.
        self.data = None
        self.len = 0
        self.capacity = 0
        return octets

    def taken(self) -> Optional[bytes]:
        """As :meth:`take`, but ``None`` when the buffer's pointer was null.

        For the calls where an absent value and an empty one differ.
        """
        if not self.data:
            return None
        return self.take()

class Port(Record):
    """A port to dial or bind: ``soyokaze_port_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("kind", c_int32), ("number", c_uint16), ("path", c_char_p), ("path_len", c_size_t)]

class EncoderSettings(Record):
    """How hard, and with how much memory, each codec encodes: ``soyokaze_encoder_settings_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("zstd_level", c_int32), ("brotli_quality", c_int32), ("brotli_window", c_int32), ("deflate_level", c_int32)]

class Limits(Record):
    """What one connection may spend on the peer's behalf: ``soyokaze_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("max_message_size", c_uint64),
        ("max_message_body_size", c_uint64),
        ("max_decompressed_body_size", c_uint64),
        ("max_start_line_size", c_uint32),
        ("max_headers_size", c_uint64),
        ("max_header_count", c_uint16),
        ("max_chunk_header_size", c_uint32),
        ("read_chunk_size", c_uint64),
        ("stream_chunk_size", c_uint64),
        ("idle_capacity", c_uint64),
        ("max_pending_handshakes", c_uint32),
        ("handshake_timeout", c_double),
        ("read_timeout", c_double),
        ("write_timeout", c_double),
        ("receive_timeout", c_double),
        ("send_timeout", c_double),
        ("inline_body_size", c_uint64),
        ("max_concurrent_streams", c_uint32),
        ("max_connection_buffer_size", c_uint64),
        ("max_premature_resets", c_uint32),
        ("max_encoder_table_size", c_uint64),
        ("max_idle_frames", c_uint32),
        ("h2_progress_octets", c_uint64),
        ("h2_linger_timeout", c_double),
        ("output_high_water", c_uint64),
        ("max_requests_per_connection", c_uint64),
        ("qpack_block_timeout", c_double),
        ("qpack_feedback_delay", c_double),
        ("qpack_feedback_timeout", c_double),
        ("max_peer_uni_streams", c_uint32),
        ("max_outstanding_sections", c_uint32),
        ("max_blocked_streams", c_uint32),
        ("tunnel_backlog", c_uint32),
        ("command_backlog", c_uint32),
        ("websocket_linger_timeout", c_double),
        ("websocket_max_fragments", c_uint32),
        ("max_cookies", c_uint32),
        ("max_cookies_per_domain", c_uint16),
        ("max_hsts_entries", c_uint32),
        ("quic_ack_hold", c_double),
        ("min_body_rate", c_double),
        ("body_rate_grace", c_double),
        ("zstd_level", c_int32),
        ("brotli_quality", c_int32),
        ("brotli_window", c_int32),
        ("deflate_level", c_int32),
        ("keepalive_interval", c_double),
        ("keepalive_timeout", c_double),
        ("h2_fair_share", c_int32),
        ("max_queued_datagrams", c_uint32),
        ("max_datagram_size", c_uint64),
        ("max_capsule_size", c_uint64),
        ("websocket_deflate", c_bool),
        ("websocket_deflate_no_context_takeover", c_bool),
        ("h2_initial_window_size", c_uint32),
        ("h2_max_send_frame_size", c_uint32),
        ("disable_grease", c_bool),
        ("disable_content_codings", c_bool),
        ("h1_linger_timeout", c_double),
    ]

class ClientLimits(Record):
    """The limits a client adds on top: ``soyokaze_client_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("message", Limits), ("connection_timeout", c_double)]

class Rate(Record):
    """One sliding-window rate limit: ``soyokaze_rate_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("period", c_double), ("count", c_uint32)]

class ServerLimits(Record):
    """The limits a server adds on top: ``soyokaze_server_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("message", Limits),
        ("backlog", c_uint32),
        ("max_connections", c_uint32),
        ("max_connections_per_ip", c_uint32),
        ("max_connection_rate", POINTER(Rate)),
        ("rate_count", c_size_t),
        ("max_connection_history", c_size_t),
        ("worker_stack_size", c_size_t),
        ("max_pending_handshakes_per_ip", c_uint32),
    ]

class TLSConfig(Record):
    """The TLS details a context is built with: ``soyokaze_tls_config_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("ciphers", Slice),
        ("groups", Slice),
        ("signature_algorithms", Slice),
        ("prefer_server_ciphers", c_bool),
        ("session_tickets", c_bool),
        ("early_data", c_bool),
        ("certificate_compression", c_bool),
        ("minimum_version", c_uint16),
    ]

class ECHEntry(Record):
    """One host's ECH configuration list: ``soyokaze_ech_entry_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("host", Slice), ("config_list", Slice)]

class OriginPath(Record):
    """An origin and the Unix socket that reaches it: ``soyokaze_origin_path_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("origin", Slice), ("path", Slice)]

class OriginCredentials(Record):
    """An origin and the credentials its challenges are answered with: ``soyokaze_origin_credentials_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("origin", Slice), ("username", Slice), ("password", Slice)]

# Any: CFUNCTYPE builds a function-pointer type at run time, which ctypes
# does not expose as a type to annotate with.
RESOLVE: Any = CFUNCTYPE(c_int64, c_void_p, POINTER(c_uint8), c_size_t, c_uint16, POINTER(c_uint8), c_size_t)
REDIRECT_POLICY: Any = CFUNCTYPE(c_bool, c_void_p, c_void_p, c_void_p, c_uint16, c_int32, c_uint32)
INTERIM_CALLBACK: Any = CFUNCTYPE(None, c_void_p, c_void_p)

class ClientConfig(Record):
    """How a client is configured: ``soyokaze_client_config_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("versions", POINTER(c_int32)),
        ("version_count", c_size_t),
        ("limits", POINTER(ClientLimits)),
        ("secure", c_bool),
        ("cookies", c_bool),
        ("hsts", c_bool),
        ("roots", POINTER(Slice)),
        ("root_count", c_size_t),
        ("tls", POINTER(TLSConfig)),
        ("ech", POINTER(ECHEntry)),
        ("ech_count", c_size_t),
        ("max_informational_responses", c_uint32),
        ("request_timeout", c_double),
        ("connection_attempt_delay", c_double),
        ("max_redirects", c_uint32),
        ("disable_pool", c_bool),
        ("pool_idle_per_origin", c_uint32),
        ("pool_idle_total", c_uint32),
        ("pool_idle_timeout", c_double),
        ("total_timeout", c_double),
        ("identity", c_void_p),
        ("unix_sockets", POINTER(OriginPath)),
        ("unix_socket_count", c_size_t),
        ("proxy", Slice),
        ("no_proxy", Slice),
        ("proxy_from_environment", c_bool),
        ("resolver", RESOLVE),
        ("resolver_context", c_void_p),
        ("max_tls_sessions", c_uint32),
        ("disable_tls_resumption", c_bool),
        ("disable_alt_svc", c_bool),
        ("max_retries", c_uint32),
        ("retry_non_idempotent", c_bool),
        ("retry_statuses", POINTER(c_uint16)),
        ("retry_status_count", c_size_t),
        ("retry_backoff", c_double),
        ("retry_max_backoff", c_double),
        ("retry_max_retry_after", c_double),
        ("credentials", POINTER(OriginCredentials)),
        ("credential_count", c_size_t),
        ("basic_over_plaintext", c_bool),
        ("expect_timeout", c_double),
        ("redirect_policy", REDIRECT_POLICY),
        ("redirect_context", c_void_p),
        ("role", c_int32),
    ]

class RequestOptions(Record):
    """Per-request settings: ``soyokaze_request_options_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("timeout", c_double), ("total_timeout", c_double)]

class StoredCookie(Record):
    """A cookie as a jar holds it: ``soyokaze_stored_cookie_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("name", Slice),
        ("value", Slice),
        ("domain", Slice),
        ("host_only", c_bool),
        ("path", Slice),
        ("secure", c_bool),
        ("expires_in", c_double),
    ]

class Security(Record):
    """What a connection turned out to be underneath: ``soyokaze_security_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("secure", c_bool),
        ("early_data", c_bool),
        ("tls", c_bool),
        ("tls_version", c_int32),
        ("tls_group", c_int32),
        ("tls_cipher", c_int32),
        ("quic", c_bool),
        ("quic_version", c_int64),
    ]

class WebSocketFrameHead(Record):
    """The head of a frame: ``soyokaze_websocket_frame_head_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("fin", c_bool),
        ("opcode", c_uint8),
        ("masked", c_bool),
        ("mask", c_uint8 * 4),
        ("start", c_size_t),
        ("length", c_size_t),
    ]

class WebSocketLimits(Record):
    """What one WebSocket connection may spend: ``soyokaze_websocket_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("max_message_size", c_uint64),
        ("websocket_max_fragments", c_uint32),
        ("websocket_linger_timeout", c_double),
        ("read_timeout", c_double),
        ("write_timeout", c_double),
        ("read_chunk_size", c_uint64),
        ("idle_capacity", c_uint64),
        ("websocket_deflate", c_bool),
        ("websocket_deflate_no_context_takeover", c_bool),
        ("deflate_level", c_uint32),
    ]

class HSTSPolicy(Record):
    """One Strict-Transport-Security policy: ``soyokaze_hsts_policy_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("max_age", c_int64), ("include_subdomains", c_bool), ("preload", c_bool)]

class NamedIdentity(Record):
    """An identity served for one server name: ``soyokaze_named_identity_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("name", Slice), ("identity", c_void_p)]

class ProxyProtocol(Record):
    """How a server reads a PROXY protocol header: ``soyokaze_proxy_protocol_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("sources", c_void_p),
        ("timeout", c_double),
        ("max_size", c_size_t),
        ("disable_v1", c_bool),
        ("disable_v2", c_bool),
    ]

class ServerEvent(Record):
    """What a server tells its observer: ``soyokaze_server_event_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("kind", c_int32),
        ("connection_id", Slice),
        ("client", Slice),
        ("version", c_int32),
        ("stream_id", c_int64),
        ("method", c_int32),
        ("target", Slice),
        ("status_code", c_int32),
        ("request_bytes", c_uint64),
        ("response_bytes", c_int64),
        ("duration", c_double),
        ("error", Slice),
        ("method_name", Slice),
    ]

# Any: CFUNCTYPE builds a function-pointer type at run time, which ctypes
# does not expose as a type to annotate with.
ON_EVENT: Any = CFUNCTYPE(None, c_void_p, POINTER(ServerEvent))

class Observer(Record):
    """A server's observer: ``soyokaze_observer_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("context", c_void_p), ("on_event", ON_EVENT)]

class ServerConfig(Record):
    """How a server is configured: ``soyokaze_server_config_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("versions", POINTER(c_int32)),
        ("version_count", c_size_t),
        ("limits", POINTER(ServerLimits)),
        ("identity", c_void_p),
        ("certificate", Slice),
        ("key", Slice),
        ("tls", POINTER(TLSConfig)),
        ("ech", c_void_p),
        ("hsts", POINTER(HSTSPolicy)),
        ("reuseport", c_bool),
        ("uds_mode", c_uint32),
        ("address", Slice),
        ("ipv6_prefix", c_uint8),
        ("accept_backoff_initial", c_double),
        ("accept_backoff_maximum", c_double),
        ("ticket_rotation", c_double),
        ("disable_quic_retry", c_bool),
        ("shutdown_timeout", c_double),
        ("client_auth_roots", POINTER(Slice)),
        ("client_auth_root_count", c_size_t),
        ("client_auth_required", c_bool),
        ("server_names", POINTER(NamedIdentity)),
        ("server_name_count", c_size_t),
        ("proxy_protocol", POINTER(ProxyProtocol)),
        ("observer", Observer),
        ("omit_server_header", c_bool),
    ]

class Field(Record):
    """One field going into an encoder: ``soyokaze_field_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("name", Slice), ("value", Slice)]

class HuffmanSymbol(Record):
    """One Huffman code word: ``soyokaze_huffman_symbol_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("code", c_uint32), ("length", c_uint8)]

class H1Limits(Record):
    """What one HTTP/1.x connection may spend: ``soyokaze_h1_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("max_message_size", c_uint64),
        ("max_message_body_size", c_uint64),
        ("max_decompressed_body_size", c_uint64),
        ("max_start_line_size", c_uint32),
        ("max_headers_size", c_uint64),
        ("max_header_count", c_uint16),
        ("max_chunk_header_size", c_uint32),
        ("inline_body_size", c_uint64),
        ("max_concurrent_streams", c_uint32),
        ("read_chunk_size", c_uint64),
        ("stream_chunk_size", c_uint64),
        ("idle_capacity", c_uint64),
        ("read_timeout", c_double),
        ("write_timeout", c_double),
        ("receive_timeout", c_double),
        ("send_timeout", c_double),
        ("min_body_rate", c_uint64),
        ("body_rate_grace", c_double),
        ("zstd_level", c_int32),
        ("brotli_quality", c_uint32),
        ("brotli_window", c_uint32),
        ("deflate_level", c_uint32),
        ("content_codings", c_bool),
        ("linger_timeout", c_double),
    ]

class H2Limits(Record):
    """What one HTTP/2 connection may spend: ``soyokaze_h2_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("max_message_size", c_uint64),
        ("max_message_body_size", c_uint64),
        ("max_decompressed_body_size", c_uint64),
        ("max_headers_size", c_uint64),
        ("max_header_count", c_uint16),
        ("max_concurrent_streams", c_uint32),
        ("max_connection_buffer_size", c_uint64),
        ("max_premature_resets", c_uint32),
        ("max_idle_frames", c_uint32),
        ("output_high_water", c_uint64),
        ("max_encoder_table_size", c_uint64),
        ("read_chunk_size", c_uint64),
        ("stream_chunk_size", c_uint64),
        ("idle_capacity", c_uint64),
        ("read_timeout", c_double),
        ("write_timeout", c_double),
        ("receive_timeout", c_double),
        ("send_timeout", c_double),
        ("progress_octets", c_uint64),
        ("linger_timeout", c_double),
        ("min_body_rate", c_uint64),
        ("body_rate_grace", c_double),
        ("zstd_level", c_int32),
        ("brotli_quality", c_uint32),
        ("brotli_window", c_uint32),
        ("deflate_level", c_uint32),
        ("keepalive_interval", c_double),
        ("keepalive_timeout", c_double),
        ("fair_share", c_uint32),
        ("initial_window_size", c_uint32),
        ("max_send_frame_size", c_uint32),
        ("max_requests_per_connection", c_uint64),
        ("content_codings", c_bool),
    ]

class H3Limits(Record):
    """What one HTTP/3 connection may spend: ``soyokaze_h3_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("max_message_size", c_uint64),
        ("max_message_body_size", c_uint64),
        ("max_decompressed_body_size", c_uint64),
        ("max_headers_size", c_uint64),
        ("max_header_count", c_uint16),
        ("max_concurrent_streams", c_uint32),
        ("max_connection_buffer_size", c_uint64),
        ("max_premature_resets", c_uint32),
        ("max_requests_per_connection", c_uint64),
        ("max_encoder_table_size", c_uint64),
        ("qpack_block_timeout", c_double),
        ("qpack_feedback_delay", c_double),
        ("qpack_feedback_timeout", c_double),
        ("max_peer_uni_streams", c_uint32),
        ("max_outstanding_sections", c_uint32),
        ("max_blocked_streams", c_uint32),
        ("tunnel_backlog", c_uint32),
        ("command_backlog", c_uint32),
        ("stream_chunk_size", c_uint64),
        ("idle_capacity", c_uint64),
        ("receive_timeout", c_double),
        ("send_timeout", c_double),
        ("min_body_rate", c_uint64),
        ("body_rate_grace", c_double),
        ("zstd_level", c_int32),
        ("brotli_quality", c_uint32),
        ("brotli_window", c_uint32),
        ("deflate_level", c_uint32),
        ("keepalive_interval", c_double),
        ("keepalive_timeout", c_double),
        ("max_datagram_size", c_uint64),
        ("max_queued_datagrams", c_uint32),
        ("grease", c_bool),
        ("content_codings", c_bool),
    ]

class H2FrameHeader(Record):
    """The head of an HTTP/2 frame: ``soyokaze_h2_frame_header_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("length", c_uint32), ("kind", c_int32), ("flags", c_uint8), ("stream_id", c_uint64)]

class H2Parameter(Record):
    """One HTTP/2 settings parameter: ``soyokaze_h2_parameter_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("id", c_uint16), ("value", c_uint32)]

class H2Settings(Record):
    """The HTTP/2 connection parameters: ``soyokaze_h2_settings_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("header_table_size", c_uint32),
        ("enable_push", c_bool),
        ("max_concurrent_streams", c_int64),
        ("initial_window_size", c_uint32),
        ("max_frame_size", c_uint32),
        ("max_header_list_size", c_int64),
        ("enable_connect_protocol", c_bool),
        ("no_rfc7540_priorities", c_bool),
    ]

class H3Parameter(Record):
    """One HTTP/3 settings parameter: ``soyokaze_h3_parameter_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("id", c_uint64), ("value", c_uint64)]

class H3Settings(Record):
    """The HTTP/3 connection parameters: ``soyokaze_h3_settings_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [
        ("qpack_max_table_capacity", c_uint64),
        ("qpack_blocked_streams", c_uint64),
        ("max_field_section_size", c_int64),
        ("enable_connect_protocol", c_bool),
        ("h3_datagram", c_bool),
    ]

# Any: CFUNCTYPE builds a function-pointer type at run time, which ctypes
# does not expose as a type to annotate with.
ON_REQUEST: Any = CFUNCTYPE(c_void_p, c_void_p, c_void_p)
ACCEPT_WEBSOCKET: Any = CFUNCTYPE(c_bool, c_void_p, c_void_p)
ON_WEBSOCKET: Any = CFUNCTYPE(None, c_void_p, c_void_p, c_void_p)
PERCENT_KEEP: Any = CFUNCTYPE(c_bool, c_void_p, c_uint8)
ON_CONNECTION: Any = CFUNCTYPE(None, c_void_p, c_void_p)
ACCEPT_UDP_PROXY: Any = CFUNCTYPE(c_bool, c_void_p, c_void_p)
ON_UDP_PROXY: Any = CFUNCTYPE(None, c_void_p, c_void_p)

class HandlerCallbacks(Record):
    """A server's handler as C sees it: ``soyokaze_handler_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("context", c_void_p), ("on_request", ON_REQUEST), ("accept_websocket", ACCEPT_WEBSOCKET), ("on_websocket", ON_WEBSOCKET), ("websocket_any_origin", c_bool), ("on_connection", ON_CONNECTION), ("accept_udp_proxy", ACCEPT_UDP_PROXY), ("on_udp_proxy", ON_UDP_PROXY), ("udp_proxy_template", Slice)]

    keepalive: "Optional[Slice]"
    """The slice the template field points into, kept alive with the struct."""

class Priority(Record):
    """A response's priority (RFC 9218): ``soyokaze_priority_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("urgency", c_uint8), ("incremental", c_bool)]

class MultipartLimits(Record):
    """What reading one form or multipart body may spend: ``soyokaze_multipart_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("max_parts", c_uint32), ("max_header_size", c_uint32), ("max_part_size", c_uint64), ("max_size", c_uint64)]

class MultipartEvent(Record):
    """One thing a multipart parser read: ``soyokaze_multipart_event_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("kind", c_int32), ("headers", c_void_p), ("data", Buffer)]

class Double:
    """How a number of seconds or a rate crosses the C ABI: the crate's
    ``ffi::Double``.

    The C structs read zero as "the default", so a number whose zero means
    something in the crate (no bound, at once, no floor) is written there as a
    negative number instead. This class does the translation both ways, so
    every Python value keeps the crate's meaning: zero is the crate's zero.
    """

    @classmethod
    def build(cls, value: float) -> float:
        """The C number for a crate value: anything not positive is ``-1``."""
        return float(value) if value > 0 else -1.0

    @classmethod
    def load(cls, value: float) -> float:
        """The crate value a C number stands for: a negative one is zero."""
        return value if value > 0 else 0.0

    @classmethod
    def optional(cls, value: Optional[float]) -> float:
        """The C number for an optional timeout argument.

        ``None`` takes the configured value, which C says with zero; the
        crate's zero (wait as long as it takes) is said with ``-1``.
        """
        return 0.0 if value is None else cls.build(value)

class Library:
    """The shared library the bindings call through, and how it is reached."""

    @classmethod
    def locate(cls) -> List[str]:
        """Every path the shared library might load from, in order.

        ``SOYOKAZE_LIBRARY`` alone when it is set. Otherwise the copy bundled
        beside this package — and, only when the package is running from a
        checkout of the repository (see :meth:`checkout`), the builds in its
        ``target`` directories as well, newest first, so that a stale build
        never wins over a fresh one. Nothing else is searched: not a
        directory derived from where the package happens to be installed,
        and not the system loader's path, either of which could load a
        library nobody asked for.
        """
        override = os.environ.get("SOYOKAZE_LIBRARY")
        if override:
            return [override]

        name = cls.filename()
        package = pathlib.Path(__file__).resolve().parent
        candidates = [package / name]

        root = cls.checkout(package)
        if root is not None:
            # ports/python (a target directory of its own) and the repository root.
            for target in (root / "ports" / "python" / "target", root / "target"):
                for profile in ("release", "debug"):
                    candidates.append(target / profile / name)

        located = [candidate for candidate in candidates if candidate.is_file()]
        if root is not None:
            located.sort(key=lambda candidate: candidate.stat().st_mtime, reverse=True)

        return [str(candidate) for candidate in located]

    @classmethod
    def filename(cls) -> str:
        """The shared library's file name on this platform."""
        if sys.platform == "darwin":
            return "libsoyokaze.dylib"
        return "libsoyokaze.so"

    @classmethod
    def checkout(cls, package: pathlib.Path) -> Optional[pathlib.Path]:
        """The repository root, when ``package`` is the source tree's own
        ``ports/python/src/soyokaze`` inside a checkout; ``None`` otherwise.

        Recognised by its layout, not by how deep the package sits: the
        crate's ``Cargo.toml`` and ``include/soyokaze.h`` beside
        ``ports/python/pyproject.toml``. An installed package (a wheel in
        ``site-packages``) has none of these around it.
        """
        if package.name != "soyokaze" or package.parent.name != "src":
            return None

        python = package.parent.parent
        root = python.parent.parent
        if python.name != "python" or python.parent.name != "ports":
            return None

        markers = (python / "pyproject.toml", root / "Cargo.toml", root / "include" / "soyokaze.h")
        return root if all(marker.is_file() for marker in markers) else None

    @classmethod
    def load(cls) -> ctypes.CDLL:
        """The shared library, tried candidate by candidate.

        A candidate the loader rejects — a stale artifact, a wrong
        architecture — is skipped rather than fatal, so a good build elsewhere
        still loads.
        """
        failures: List[str] = []

        for candidate in cls.locate():
            try:
                return ctypes.CDLL(candidate)
            except OSError as failure:
                failures.append(str(failure))

        listed = "".join(f"\n  - {failure}" for failure in failures)
        raise OSError(f"the soyokaze shared library was not loaded; build it with `cargo build` or point SOYOKAZE_LIBRARY at it{listed}")

    @classmethod
    def declare(cls, name: str, restype: Any, *argtypes: Any) -> Any:
        """Declares one exported function's signature and returns it.

        ``restype``, the ``argtypes`` and the function are ctypes' own
        objects, whose types ctypes leaves unexposed: a ctypes type, a
        ``Structure`` subclass or ``None``, and a foreign function pointer.
        """
        function = getattr(library, name)
        function.restype = restype
        function.argtypes = list(argtypes)

        # A size right after octets or an array is that argument's length,
        # which cannot be out of range.
        lengths = {index for index in range(1, len(argtypes)) if argtypes[index] is c_size_t and (argtypes[index - 1] is c_char_p or hasattr(argtypes[index - 1], "contents"))}
        checks = [(index, kind) for index, kind in enumerate(argtypes) if kind in Integer.KINDS and index not in lengths]
        if checks:
            function = cls.checked(function, checks)
            setattr(library, name, function)
        return function

    @classmethod
    def checked(cls, function: Any, checks: Sequence[Tuple[int, Any]]) -> Any:
        """``function``, refusing an int argument its type cannot hold.

        Not done with a ``from_param`` of our own, which ctypes answers with
        its ``ArgumentError`` whatever it raises. ``checks`` are the indexes
        of the arguments to look at and their types; ``Any`` as in
        :meth:`declare`.
        """
        ranges = [(index, kind, Integer.lowest(kind), Integer.highest(kind)) for index, kind in checks]

        def call(*arguments: Any) -> Any:
            for index, kind, lowest, highest in ranges:
                value = arguments[index]
                if isinstance(value, int) and not lowest <= value <= highest:
                    Integer.check(kind, value, f"argument {index + 1}")
            return function(*arguments)

        call.__name__ = function.__name__
        return call

    @classmethod
    def encoded(cls, text: Union[str, bytes, bytearray, memoryview]) -> bytes:
        """Octets for an argument that may be ``str`` or ``bytes``."""
        if isinstance(text, str):
            return text.encode()
        return cls.octets(text)

    @classmethod
    def octets(cls, data: Union[bytes, bytearray, memoryview]) -> bytes:
        """``data`` as ``bytes``; :class:`TypeError` for what is not octets.

        Anything that gives out its memory as a buffer is octets, an
        ``array.array`` say, and so is what defines ``__bytes__``, as
        :class:`Octets <soyokaze.types.Octets>` does. ``bytes(data)`` alone
        would take an int for a count, and make that many NUL octets of it, or
        an iterable of ints for octets.
        """
        if isinstance(data, bytes):
            return data
        if hasattr(type(data), "__bytes__"):
            return bytes(data)
        try:
            return memoryview(data).tobytes()
        except TypeError:
            raise TypeError(f"octets are bytes or another buffer, not {type(data).__name__}") from None

    @classmethod
    def version(cls) -> Optional[str]:
        """The crate's version, as ``MAJOR.MINOR.PATCH``."""
        return library.soyokaze_version().text()

library: ctypes.CDLL = Library.load()


# ------------------------------------------------------------------- common
Library.declare("soyokaze_buffer_free", None, Buffer)
Library.declare("soyokaze_version", Slice)
Library.declare("soyokaze_limits_default", Limits)
Library.declare("soyokaze_limits_compact", Limits)
Library.declare("soyokaze_runtime_new", c_void_p, c_uint32)
Library.declare("soyokaze_runtime_new_with", c_void_p, c_uint32, c_uint32)
Library.declare("soyokaze_runtime_free", None, c_void_p)

# ------------------------------------------------------------------- errors
Library.declare("soyokaze_error_free", None, c_void_p)
Library.declare("soyokaze_error_status", c_int32, c_void_p)
Library.declare("soyokaze_error_message", Slice, c_void_p)
Library.declare("soyokaze_error_stream_id", c_int64, c_void_p)
Library.declare("soyokaze_error_code", c_int64, c_void_p)
Library.declare("soyokaze_status_message", Slice, c_int32)
Library.declare("soyokaze_error_reason", Slice, c_void_p)
Library.declare("soyokaze_error_new", c_void_p, c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_error_stream", c_void_p, c_uint64, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_error_tls", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_error_quic", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_error_on_stream", c_void_p, c_void_p, c_uint64, c_uint64)

# --------------------------------------------------------------- vocabulary
Library.declare("soyokaze_port_transport", c_int32, POINTER(Port))
Library.declare("soyokaze_port_carries", c_bool, POINTER(Port), c_int32)
Library.declare("soyokaze_port_offers", c_size_t, POINTER(Port), POINTER(c_int32), c_size_t, POINTER(c_int32))
Library.declare("soyokaze_version_alpn", Slice, c_int32)
Library.declare("soyokaze_version_from_alpn", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_version_major", c_uint8, c_int32)
Library.declare("soyokaze_version_transport", c_int32, c_int32)
Library.declare("soyokaze_version_name", Slice, c_int32)
Library.declare("soyokaze_version_parse", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_alpn_wire", Buffer, POINTER(c_int32), c_size_t)
Library.declare("soyokaze_alpn_select", Slice, POINTER(c_int32), c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_alpn_negotiated", c_int32, c_char_p, c_size_t, POINTER(c_int32), c_size_t, POINTER(c_int32), POINTER(c_void_p))
Library.declare("soyokaze_method_name", Slice, c_int32)
Library.declare("soyokaze_method_parse", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_method_is_safe", c_bool, c_int32)
Library.declare("soyokaze_method_is_idempotent", c_bool, c_int32)
Library.declare("soyokaze_message_method_name", Slice, c_void_p)
Library.declare("soyokaze_message_set_method_name", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_request_new_named", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_role_is_client", c_bool, c_int32)
Library.declare("soyokaze_role_is_server", c_bool, c_int32)
Library.declare("soyokaze_header_case_from_version", c_int32, c_int32)
Library.declare("soyokaze_header_case_apply", Buffer, c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_header_case_apply_in_place", c_bool, c_int32, POINTER(c_uint8), c_size_t)

# ------------------------------------------------------------------ headers
Library.declare("soyokaze_headers_well_known", c_uint32, c_char_p, c_size_t)
Library.declare("soyokaze_headers_bit", c_uint32, c_bool, c_uint32)
Library.declare("soyokaze_headers_named", c_bool, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_headers_new", c_void_p)
Library.declare("soyokaze_headers_with_capacity", c_void_p, c_size_t)
Library.declare("soyokaze_headers_free", None, c_void_p)
Library.declare("soyokaze_headers_len", c_size_t, c_void_p)
Library.declare("soyokaze_headers_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_headers_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_headers_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_headers_contains", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_absent", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_get", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_get_all_count", c_size_t, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_get_all", Slice, c_void_p, c_char_p, c_size_t, c_size_t)
Library.declare("soyokaze_headers_get_bytes", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_get_all_bytes_count", c_size_t, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_headers_get_all_bytes", Slice, c_void_p, c_char_p, c_size_t, c_size_t)
Library.declare("soyokaze_headers_append", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_headers_prepend", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_headers_append_lowercase", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_headers_set", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_headers_remove", c_bool, c_void_p, c_char_p, c_size_t)

# ---------------------------------------------------------------------- url
Library.declare("soyokaze_url_default_port", c_uint16, c_char_p, c_size_t)
Library.declare("soyokaze_url_authority_of", Buffer, c_char_p, c_size_t, c_char_p, c_size_t, c_uint16)
Library.declare("soyokaze_url_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_url_free", None, c_void_p)
Library.declare("soyokaze_url_scheme", Slice, c_void_p)
Library.declare("soyokaze_url_host", Slice, c_void_p)
Library.declare("soyokaze_url_target", Slice, c_void_p)
Library.declare("soyokaze_url_port", c_uint16, c_void_p)
Library.declare("soyokaze_url_is_secure", c_bool, c_void_p)
Library.declare("soyokaze_url_authority", Buffer, c_void_p)

# ------------------------------------------------------------------ message
Library.declare("soyokaze_message_new", c_void_p, c_int32)
Library.declare("soyokaze_request_new", c_void_p, c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_message_request", c_void_p, c_int32, c_char_p, c_size_t, c_int32)
Library.declare("soyokaze_message_response", c_void_p, c_uint16, c_int32)
Library.declare("soyokaze_message_free", None, c_void_p)
Library.declare("soyokaze_message_version", c_int32, c_void_p)
Library.declare("soyokaze_message_method", c_int32, c_void_p)
Library.declare("soyokaze_message_status_code", c_int32, c_void_p)
Library.declare("soyokaze_message_target", Slice, c_void_p)
Library.declare("soyokaze_message_path", Slice, c_void_p)
Library.declare("soyokaze_message_query", Slice, c_void_p)
Library.declare("soyokaze_message_param_count", c_size_t, c_void_p)
Library.declare("soyokaze_message_param_at", c_bool, c_void_p, c_size_t, POINTER(Buffer), POINTER(Buffer))
Library.declare("soyokaze_message_param", c_bool, c_void_p, c_char_p, c_size_t, POINTER(Buffer))
Library.declare("soyokaze_message_add_param", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_message_is_request", c_bool, c_void_p)
Library.declare("soyokaze_message_is_response", c_bool, c_void_p)
Library.declare("soyokaze_message_is_informational", c_bool, c_void_p)
Library.declare("soyokaze_message_secure", c_bool, c_void_p)
Library.declare("soyokaze_message_set_secure", c_bool, c_void_p, c_bool)
Library.declare("soyokaze_message_header_count", c_size_t, c_void_p)
Library.declare("soyokaze_message_fields", c_size_t, c_void_p, c_bool, POINTER(Field), c_size_t)
Library.declare("soyokaze_message_header_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_message_header_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_message_header", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_header_bytes", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_append_header", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_header", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_message_remove_header", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_trailer_count", c_size_t, c_void_p)
Library.declare("soyokaze_message_trailer_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_message_trailer_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_message_trailer", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_trailer_bytes", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_append_trailer", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_trailer", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_message_remove_trailer", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_version", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_message_set_method", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_message_set_target", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_status_code", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_message_opens_tunnel", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_message_headers", c_void_p, c_void_p)
Library.declare("soyokaze_message_trailers", c_void_p, c_void_p)
Library.declare("soyokaze_message_stream_id", c_int64, c_void_p)
Library.declare("soyokaze_message_set_stream_id", c_bool, c_void_p, c_int64)
Library.declare("soyokaze_message_connection_id", Slice, c_void_p)
Library.declare("soyokaze_message_set_connection_id", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_early_data", c_bool, c_void_p)
Library.declare("soyokaze_message_tls", c_bool, c_void_p)
Library.declare("soyokaze_message_tls_version", c_int32, c_void_p)
Library.declare("soyokaze_message_tls_group", c_int32, c_void_p)
Library.declare("soyokaze_message_tls_cipher", c_int32, c_void_p)
Library.declare("soyokaze_message_quic", c_bool, c_void_p)
Library.declare("soyokaze_message_quic_version", c_int64, c_void_p)
Library.declare("soyokaze_message_peer_certificate", Slice, c_void_p)
Library.declare("soyokaze_message_informational_count", c_size_t, c_void_p)
Library.declare("soyokaze_message_informational_at", c_void_p, c_void_p, c_size_t)
Library.declare("soyokaze_message_set_interim_callback", c_bool, c_void_p, INTERIM_CALLBACK, c_void_p)
Library.declare("soyokaze_message_set_body_data", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_body_text", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_body_file", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_clear_body", c_bool, c_void_p)
Library.declare("soyokaze_message_body_kind", c_int32, c_void_p)
Library.declare("soyokaze_message_body_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_message_body_inline", Slice, c_void_p)
Library.declare("soyokaze_message_body_path", Slice, c_void_p)
Library.declare("soyokaze_message_body_len", c_int64, c_void_p)
Library.declare("soyokaze_message_body", c_int32, c_void_p, c_void_p, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_message_set_body_channel", c_void_p, c_void_p, c_size_t, c_int64)
Library.declare("soyokaze_body_sender_send", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_body_sender_abort", None, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_body_sender_set_trailers", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_body_sender_free", None, c_void_p)
Library.declare("soyokaze_message_move_body", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_message_client", Buffer, c_void_p)
Library.declare("soyokaze_message_compression", c_int32, c_void_p)
Library.declare("soyokaze_message_set_compression", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_message_is_compressed", c_bool, c_void_p)
Library.declare("soyokaze_message_accepted", c_int32, c_void_p)
Library.declare("soyokaze_message_materialize", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_message_next_body_piece", c_int32, c_void_p, c_void_p, POINTER(Buffer), POINTER(c_bool), POINTER(c_void_p))
Library.declare("soyokaze_message_compress", c_int32, c_void_p, c_int32, POINTER(c_void_p))
Library.declare("soyokaze_message_compress_with", c_int32, c_void_p, c_int32, POINTER(EncoderSettings), POINTER(c_void_p))
Library.declare("soyokaze_message_decompress", c_int32, c_void_p, c_uint64, POINTER(c_void_p))

# -------------------------------------------------------------- compression

Library.declare("soyokaze_compression_name", Slice, c_int32)
Library.declare("soyokaze_compression_parse", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_compression_count", c_size_t)
Library.declare("soyokaze_compression_coding", c_int32, c_size_t)
Library.declare("soyokaze_compression_accepted_field", Slice)
Library.declare("soyokaze_compression_accepted", c_int32, c_void_p)
Library.declare("soyokaze_compression_applied", c_int32, c_void_p)
Library.declare("soyokaze_compression_encoded", c_bool, c_void_p)
Library.declare("soyokaze_compression_quality", c_float, c_char_p, c_size_t)
Library.declare("soyokaze_compression_qvalue", c_float, c_char_p, c_size_t)
Library.declare("soyokaze_compression_encode", c_int32, c_int32, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_compression_decode", c_int32, c_int32, c_char_p, c_size_t, c_uint64, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_compression_encode_with", c_int32, c_int32, c_char_p, c_size_t, POINTER(EncoderSettings), POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_encoder_settings_default", EncoderSettings)
Library.declare("soyokaze_encoder_settings_compact", EncoderSettings)

# ---------------------------------------------------------------- responses
Library.declare("soyokaze_response_new", c_void_p, c_uint16, c_char_p, c_size_t)
Library.declare("soyokaze_plain_text_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_html_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_markdown_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_json_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_file_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_file_response_serve", c_void_p, c_void_p, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_redirect_response", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_message_set_cookie", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_message_delete_cookie", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_status_reason", Slice, c_uint16)
Library.declare("soyokaze_content_type", Slice, c_char_p, c_size_t)
Library.declare("soyokaze_response_upgrade_required", c_void_p, c_void_p, c_int32, c_char_p, c_size_t)

# ------------------------------------------------------------------ cookies
Library.declare("soyokaze_cookie_new", c_void_p)
Library.declare("soyokaze_cookie_parse", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_cookie_parse_bytes", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_cookie_free", None, c_void_p)
Library.declare("soyokaze_cookie_count", c_size_t, c_void_p)
Library.declare("soyokaze_cookie_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_cookie_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_cookie_get", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_cookie_append", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_cookie_build", Buffer, c_void_p)
Library.declare("soyokaze_setcookie_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_setcookie_free", None, c_void_p)
Library.declare("soyokaze_setcookie_name", Slice, c_void_p)
Library.declare("soyokaze_setcookie_value", Slice, c_void_p)
Library.declare("soyokaze_setcookie_expires", Slice, c_void_p)
Library.declare("soyokaze_setcookie_max_age", c_bool, c_void_p, POINTER(c_int64))
Library.declare("soyokaze_setcookie_domain", Slice, c_void_p)
Library.declare("soyokaze_setcookie_path", Slice, c_void_p)
Library.declare("soyokaze_setcookie_secure", c_bool, c_void_p)
Library.declare("soyokaze_setcookie_httponly", c_bool, c_void_p)
Library.declare("soyokaze_setcookie_samesite", c_int32, c_void_p)
Library.declare("soyokaze_setcookie_set_value", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_set_expires", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_set_max_age", c_bool, c_void_p, c_bool, c_int64)
Library.declare("soyokaze_setcookie_set_domain", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_set_path", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_set_secure", c_bool, c_void_p, c_bool)
Library.declare("soyokaze_setcookie_set_httponly", c_bool, c_void_p, c_bool)
Library.declare("soyokaze_setcookie_set_samesite", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_setcookie_build", c_int32, c_void_p, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_cookiejar_new", c_void_p, POINTER(Limits))
Library.declare("soyokaze_cookiejar_free", None, c_void_p)
Library.declare("soyokaze_cookiejar_learn", c_bool, c_void_p, c_void_p, POINTER(Slice), c_size_t)
Library.declare("soyokaze_cookiejar_cookie", Buffer, c_void_p, c_void_p)
Library.declare("soyokaze_cookiejar_prune", None, c_void_p)
Library.declare("soyokaze_cookie_default_max_cookies", c_uint32)
Library.declare("soyokaze_cookie_default_max_cookies_per_domain", c_uint16)
Library.declare("soyokaze_cookie_is_separator", c_bool, c_uint8)
Library.declare("soyokaze_samesite_name", Slice, c_int32)
Library.declare("soyokaze_samesite_parse", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_setcookie_age", c_bool, c_char_p, c_size_t, POINTER(c_int64))
Library.declare("soyokaze_cookie_path_matches", c_bool, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_cookie_default_path", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_cookiejar_count", c_size_t, c_void_p)
Library.declare("soyokaze_cookiejar_max_cookies", c_uint32, c_void_p)
Library.declare("soyokaze_cookiejar_max_cookies_per_domain", c_uint16, c_void_p)
Library.declare("soyokaze_cookiejar_entry", c_bool, c_void_p, c_size_t, POINTER(StoredCookie), POINTER(Buffer))
Library.declare("soyokaze_cookiejar_set_public_suffixes", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_cookiejar_is_public_suffix", c_bool, c_void_p, c_char_p, c_size_t)

# --------------------------------------------------------------------- hsts
Library.declare("soyokaze_hsts_policy_parse", c_bool, c_char_p, c_size_t, POINTER(HSTSPolicy))
Library.declare("soyokaze_hsts_policy_build", Buffer, POINTER(HSTSPolicy))
Library.declare("soyokaze_hsts_store_new", c_void_p, POINTER(Limits))
Library.declare("soyokaze_hsts_store_free", None, c_void_p)
Library.declare("soyokaze_hsts_store_learn", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_bool)
Library.declare("soyokaze_hsts_store_is_known_host", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_hsts_store_prune", None, c_void_p)
Library.declare("soyokaze_hsts_default_max_entries", c_uint32)
Library.declare("soyokaze_hsts_policy_new", HSTSPolicy, c_int64)
Library.declare("soyokaze_hsts_normalize", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_hsts_store_len", c_size_t, c_void_p)
Library.declare("soyokaze_hsts_store_max_entries", c_uint32, c_void_p)

# ---------------------------------------------------------------------- tls
Library.declare("soyokaze_tls_config_default", TLSConfig)
Library.declare("soyokaze_identity_new", c_void_p, POINTER(Slice), c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_identity_from_pkcs12", c_int32, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_identity_free", None, c_void_p)
Library.declare("soyokaze_ech_keys_generate", c_int32, c_char_p, c_size_t, c_uint8, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_ech_keys_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_ech_keys_free", None, c_void_p)
Library.declare("soyokaze_ech_keys_config", Slice, c_void_p)
Library.declare("soyokaze_ech_keys_private_key", Slice, c_void_p)
Library.declare("soyokaze_ech_keys_config_list", Buffer, c_void_p)
Library.declare("soyokaze_ech_config_list_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_ech_config_list_free", None, c_void_p)
Library.declare("soyokaze_ech_config_list_count", c_size_t, c_void_p)
Library.declare("soyokaze_ech_config_version", c_uint16, c_void_p, c_size_t)
Library.declare("soyokaze_ech_config_public_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_ech_config_maximum_name_length", c_int32, c_void_p, c_size_t)
Library.declare("soyokaze_tls_version_1_3", c_uint16)
Library.declare("soyokaze_format_sequence", c_uint8)
Library.declare("soyokaze_format_of", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_format_certificate_count", c_ssize_t, c_char_p, c_size_t)
Library.declare("soyokaze_format_certificate", Buffer, c_char_p, c_size_t, c_size_t)
Library.declare("soyokaze_format_private_key", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_security_default", Security)
Library.declare("soyokaze_security_quic", Security, c_int64)
Library.declare("soyokaze_security_apply", c_bool, POINTER(Security), c_void_p)
Library.declare("soyokaze_message_security", Security, c_void_p)
Library.declare("soyokaze_ech_config_supported_version", c_uint16)
Library.declare("soyokaze_ech_kem_x25519_hkdf_sha256", c_uint16)
Library.declare("soyokaze_ech_kdf_hkdf_sha256", c_uint16)
Library.declare("soyokaze_ech_aead_aes_128_gcm", c_uint16)
Library.declare("soyokaze_ech_maximum_name_length", c_uint8)
Library.declare("soyokaze_ech_keys_encode", Buffer, c_char_p, c_size_t, c_uint8, c_char_p, c_size_t)
Library.declare("soyokaze_identity_certificate_count", c_ssize_t, c_void_p)
Library.declare("soyokaze_identity_certificate", Buffer, c_void_p, c_size_t)
Library.declare("soyokaze_identity_private_key", Buffer, c_void_p)

# ------------------------------------------------------------------- client
Library.declare("soyokaze_versions_count", c_size_t)
Library.declare("soyokaze_versions_at", c_int32, c_size_t)
Library.declare("soyokaze_versions", POINTER(c_int32))
Library.declare("soyokaze_gate_new", c_void_p, c_uint32, c_uint32, POINTER(Rate), c_size_t, c_size_t)
Library.declare("soyokaze_gate_free", None, c_void_p)
Library.declare("soyokaze_gate_count", c_uint32, c_void_p)
Library.declare("soyokaze_gate_max_connections", c_uint32, c_void_p)
Library.declare("soyokaze_gate_max_connections_per_ip", c_uint32, c_void_p)
Library.declare("soyokaze_gate_max_connection_history", c_size_t, c_void_p)
Library.declare("soyokaze_gate_rate_count", c_size_t, c_void_p)
Library.declare("soyokaze_gate_rate", Rate, c_void_p, c_size_t)
Library.declare("soyokaze_gate_window", c_double, c_void_p)
Library.declare("soyokaze_gate_count_for", c_uint32, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_gate_admit", c_void_p, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_gate_sweep", None, c_void_p)
Library.declare("soyokaze_permit_free", None, c_void_p)
Library.declare("soyokaze_permit_address", Buffer, c_void_p)
Library.declare("soyokaze_permit_gate", c_void_p, c_void_p)

Library.declare("soyokaze_client_limits_default", ClientLimits)
Library.declare("soyokaze_client_limits_compact", ClientLimits)
Library.declare("soyokaze_client_id", Buffer, c_void_p, c_char_p, c_size_t, POINTER(Port))
Library.declare("soyokaze_client_authority", Buffer, c_void_p, c_char_p, c_size_t, POINTER(Port))
Library.declare("soyokaze_client_ech", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_client_prior_version", c_int32, c_void_p, POINTER(c_int32), POINTER(c_void_p))
Library.declare("soyokaze_client_only_quic", c_bool, c_void_p)
Library.declare("soyokaze_client_version_count", c_size_t, c_void_p)
Library.declare("soyokaze_client_version_at", c_int32, c_void_p, c_size_t)
Library.declare("soyokaze_client_jar", c_void_p, c_void_p)
Library.declare("soyokaze_client_store", c_void_p, c_void_p)
Library.declare("soyokaze_client_apply_hsts", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_client_request_finalizer", c_void_p, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_client_config_default", ClientConfig)
Library.declare("soyokaze_client_new", c_void_p, POINTER(ClientConfig))
Library.declare("soyokaze_client_free", None, c_void_p)
Library.declare("soyokaze_client_send", c_int32, c_void_p, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_request_options_default", RequestOptions)
Library.declare("soyokaze_client_send_with", c_int32, c_void_p, c_void_p, c_void_p, POINTER(RequestOptions), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_get", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_open", c_int32, c_void_p, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_connect", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, POINTER(Port), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_request", c_int32, c_void_p, c_void_p, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_websocket", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_websocket_with", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, c_void_p, POINTER(Slice), c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_client_alternative_count", c_size_t, c_void_p)
Library.declare("soyokaze_client_clear_alternatives", None, c_void_p)
Library.declare("soyokaze_client_network_changed", None, c_void_p)
Library.declare("soyokaze_connection_version", c_int32, c_void_p)
Library.declare("soyokaze_connection_role", c_int32, c_void_p)
Library.declare("soyokaze_connection_id", Buffer, c_void_p)
Library.declare("soyokaze_connection_client", Buffer, c_void_p)
Library.declare("soyokaze_connection_reusable", c_bool, c_void_p)
Library.declare("soyokaze_connection_send", c_int32, c_void_p, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_connection_receive", c_int32, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_connection_open_websocket", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_connection_close", None, c_void_p, c_void_p)
Library.declare("soyokaze_connection_interrupt", None, c_void_p)
Library.declare("soyokaze_connection_interrupter", c_void_p, c_void_p)
Library.declare("soyokaze_interrupter_raise", None, c_void_p)
Library.declare("soyokaze_interrupter_free", None, c_void_p)
Library.declare("soyokaze_connection_free", None, c_void_p)

# ---------------------------------------------------------------- websocket
Library.declare("soyokaze_websocket_free", None, c_void_p)
Library.declare("soyokaze_websocket_role", c_int32, c_void_p)
Library.declare("soyokaze_websocket_closing", c_bool, c_void_p)
Library.declare("soyokaze_websocket_deflate", c_bool, c_void_p)
Library.declare("soyokaze_websocket_id", Buffer, c_void_p)
Library.declare("soyokaze_websocket_subprotocol", Slice, c_void_p)
Library.declare("soyokaze_websocket_send", c_int32, c_void_p, c_bool, c_uint8, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_websocket_receive", c_int32, c_void_p, POINTER(c_bool), POINTER(c_uint8), POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_websocket_send_message", c_int32, c_void_p, c_uint8, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_websocket_receive_message", c_int32, c_void_p, POINTER(c_uint8), POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_websocket_close", c_bool, c_void_p, c_uint16, c_char_p, c_size_t)
Library.declare("soyokaze_websocket_interrupt", None, c_void_p)
Library.declare("soyokaze_websocket_interrupt_send", None, c_void_p)
Library.declare("soyokaze_websocket_interrupt_receive", None, c_void_p)
Library.declare("soyokaze_websocket_origin_allowed", c_bool, c_void_p, POINTER(Slice), c_size_t, c_bool)
Library.declare("soyokaze_websocket_same_origin", c_bool, c_void_p)
Library.declare("soyokaze_websocket_forbidden", c_void_p, c_void_p, c_int32)
Library.declare("soyokaze_websocket_guid", Slice)
Library.declare("soyokaze_websocket_version", Slice)
Library.declare("soyokaze_websocket_protocol", Slice)
Library.declare("soyokaze_websocket_maximum_control_payload", c_size_t)
Library.declare("soyokaze_websocket_opcode_known", c_bool, c_uint8)
Library.declare("soyokaze_websocket_opcode_control", c_bool, c_uint8)
Library.declare("soyokaze_websocket_close_code_known", c_bool, c_uint16)
Library.declare("soyokaze_websocket_close_code_permitted", c_bool, c_uint16)
Library.declare("soyokaze_websocket_random", c_bool, POINTER(c_uint8), c_size_t)
Library.declare("soyokaze_websocket_masking_key", Buffer)
Library.declare("soyokaze_websocket_apply_mask", c_bool, c_char_p, POINTER(c_uint8), c_size_t)
Library.declare("soyokaze_websocket_frame_head", c_int32, c_char_p, c_size_t, POINTER(WebSocketFrameHead), POINTER(c_void_p))
Library.declare("soyokaze_websocket_frame_encode", Buffer, c_bool, c_uint8, c_char_p, c_char_p, c_size_t)
Library.declare("soyokaze_websocket_frame_decode", c_int32, c_char_p, c_size_t, POINTER(WebSocketFrameHead), POINTER(Buffer), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_websocket_accept_key", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_websocket_nonce", Buffer)
Library.declare("soyokaze_websocket_upgrade_request", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_char_p, c_size_t, c_int32)
Library.declare("soyokaze_websocket_upgrade_response", c_void_p, c_char_p, c_size_t, c_int32)
Library.declare("soyokaze_websocket_verify_upgrade_request", c_int32, c_void_p, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_websocket_verify_upgrade_response", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_websocket_connect_request", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_int32)
Library.declare("soyokaze_websocket_connect_response", c_void_p, c_int32)
Library.declare("soyokaze_websocket_verify_connect_request", c_int32, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_websocket_verify_connect_response", c_int32, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_websocket_requested", c_bool, c_void_p)
Library.declare("soyokaze_websocket_verify", c_int32, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_websocket_refusal", c_void_p, c_void_p, c_int32)
Library.declare("soyokaze_websocket_token_present", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_websocket_limits_default", WebSocketLimits)
Library.declare("soyokaze_websocket_limits_of", WebSocketLimits, POINTER(Limits))
Library.declare("soyokaze_websocket_limits", WebSocketLimits, c_void_p)

# ------------------------------------------------------------------- server
Library.declare("soyokaze_server_limits_default", ServerLimits)
Library.declare("soyokaze_server_limits_compact", ServerLimits)
Library.declare("soyokaze_cores", c_uint32)
Library.declare("soyokaze_server_new", c_void_p, POINTER(ServerConfig))
Library.declare("soyokaze_server_free", None, c_void_p)
Library.declare("soyokaze_server_serve", c_int32, c_void_p, c_void_p, POINTER(HandlerCallbacks), POINTER(Port), c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_server_handle_port", c_uint16, c_void_p)
Library.declare("soyokaze_server_handle_address_count", c_size_t, c_void_p)
Library.declare("soyokaze_server_handle_port_at", c_uint16, c_void_p, c_size_t)
Library.declare("soyokaze_server_handle_close", c_int32, c_void_p, c_void_p, c_double)
Library.declare("soyokaze_server_callbacks_in_flight", c_size_t)
Library.declare("soyokaze_client_callbacks_in_flight", c_size_t)
Library.declare("soyokaze_server_handle_callbacks", c_void_p, c_void_p)
Library.declare("soyokaze_cluster_callbacks", c_void_p, c_void_p)
Library.declare("soyokaze_callback_count_in_flight", c_size_t, c_void_p)
Library.declare("soyokaze_callback_count_seal", None, c_void_p)
Library.declare("soyokaze_callback_count_free", None, c_void_p)
Library.declare("soyokaze_handler_default", HandlerCallbacks)
Library.declare("soyokaze_server_handle_signal", c_void_p, c_void_p)
Library.declare("soyokaze_cluster_signal", c_void_p, c_void_p)
Library.declare("soyokaze_shutdown_signalled", c_bool, c_void_p)
Library.declare("soyokaze_shutdown_free", None, c_void_p)
Library.declare("soyokaze_server_config_default", ServerConfig)
Library.declare("soyokaze_server_run", c_int32, c_void_p, POINTER(HandlerCallbacks), POINTER(Port), c_size_t, c_uint32, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_server_run_with", c_int32, c_void_p, POINTER(HandlerCallbacks), POINTER(Port), c_size_t, c_uint32, c_uint32, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_cluster_port", c_uint16, c_void_p)
Library.declare("soyokaze_cluster_address_count", c_size_t, c_void_p)
Library.declare("soyokaze_cluster_port_at", c_uint16, c_void_p, c_size_t)
Library.declare("soyokaze_cluster_workers", c_uint32, c_void_p)
Library.declare("soyokaze_cluster_close", None, c_void_p, c_double)
Library.declare("soyokaze_cluster_address_at", Buffer, c_void_p, c_size_t)
Library.declare("soyokaze_server_handle_address_at", Buffer, c_void_p, c_size_t)
Library.declare("soyokaze_server_version_count", c_size_t, c_void_p)
Library.declare("soyokaze_server_version_at", c_int32, c_void_p, c_size_t)
Library.declare("soyokaze_server_reuseport", c_bool, c_void_p)
Library.declare("soyokaze_server_uds_mode", c_uint32, c_void_p)
Library.declare("soyokaze_server_limits_gate", c_void_p, POINTER(ServerLimits))
Library.declare("soyokaze_server_open", c_int32, c_void_p, POINTER(Port), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_raw_socket_free", None, c_void_p)
Library.declare("soyokaze_raw_socket_address", Buffer, c_void_p)
Library.declare("soyokaze_raw_socket_port", c_uint16, c_void_p)
Library.declare("soyokaze_raw_socket_share", c_int32, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_raw_socket_descriptor", c_int32, c_void_p)
Library.declare("soyokaze_raw_socket_from_descriptor", c_int32, c_int32, c_int32, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_server_adopt", c_int32, c_void_p, c_void_p, POINTER(HandlerCallbacks), POINTER(c_void_p), c_size_t, POINTER(c_void_p), POINTER(c_void_p))

# ---------------------------------------------------------------- finalizer
Library.declare("soyokaze_http_date", Buffer, c_uint64)
Library.declare("soyokaze_date_length", c_size_t)
Library.declare("soyokaze_day_name", Slice, c_size_t)
Library.declare("soyokaze_month_name", Slice, c_size_t)
Library.declare("soyokaze_civil_from_days", None, c_int64, POINTER(c_int64), POINTER(c_uint32), POINTER(c_uint32))
Library.declare("soyokaze_date_cache_new", c_void_p)
Library.declare("soyokaze_date_cache_free", None, c_void_p)
Library.declare("soyokaze_date_cache_now", Buffer, c_void_p)
Library.declare("soyokaze_response_finalizer_new", c_void_p, POINTER(HSTSPolicy))
Library.declare("soyokaze_response_finalizer_free", None, c_void_p)
Library.declare("soyokaze_response_finalizer_finalize", c_bool, c_void_p, c_int32, c_bool, c_void_p)
Library.declare("soyokaze_request_finalizer_new", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_request_finalizer_free", None, c_void_p)
Library.declare("soyokaze_request_finalizer_authority", Slice, c_void_p)
Library.declare("soyokaze_request_finalizer_with_alt_used", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_request_finalizer_alt_used", Slice, c_void_p)
Library.declare("soyokaze_request_finalizer_finalize", c_bool, c_void_p, c_int32, c_void_p)
Library.declare("soyokaze_request_finalizer_finalize_with", c_bool, c_void_p, c_int32, c_bool, c_void_p)
Library.declare("soyokaze_message_finalize_response", c_bool, c_void_p, c_void_p, POINTER(HSTSPolicy))
Library.declare("soyokaze_message_finalize_request", c_bool, c_void_p, c_char_p, c_size_t)

# ----------------------------------------------------------------- protocol
Library.declare("soyokaze_read_buffer_default_chunk_size", c_size_t)
Library.declare("soyokaze_read_buffer_chunk_ramp", c_size_t)
Library.declare("soyokaze_read_buffer_oversized", c_bool, c_size_t, c_size_t, c_size_t)
Library.declare("soyokaze_read_buffer_new", c_void_p)
Library.declare("soyokaze_read_buffer_with_chunk_size", c_void_p, c_size_t)
Library.declare("soyokaze_read_buffer_free", None, c_void_p)
Library.declare("soyokaze_read_buffer_chunk_size", c_size_t, c_void_p)
Library.declare("soyokaze_read_buffer_set_chunk_size", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_read_buffer_len", c_size_t, c_void_p)
Library.declare("soyokaze_read_buffer_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_read_buffer_eof", c_bool, c_void_p)
Library.declare("soyokaze_read_buffer_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_read_buffer_bytes", Slice, c_void_p)
Library.declare("soyokaze_read_buffer_extend", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_read_buffer_consume", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_read_buffer_take", Buffer, c_void_p, c_size_t)
Library.declare("soyokaze_read_buffer_reclaim", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_pseudo_request_count", c_size_t)
Library.declare("soyokaze_pseudo_request_name", Slice, c_size_t)
Library.declare("soyokaze_pseudo_response_count", c_size_t)
Library.declare("soyokaze_pseudo_response_name", Slice, c_size_t)
Library.declare("soyokaze_connection_specific_count", c_size_t)
Library.declare("soyokaze_connection_specific_name", Slice, c_size_t)
Library.declare("soyokaze_connection_specific", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_pseudo_status", Buffer, c_uint16)
Library.declare("soyokaze_fields_of_message", c_int32, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_fields_to_message", c_int32, c_void_p, c_int32, POINTER(c_void_p), POINTER(c_void_p))

Library.declare("soyokaze_varint_maximum", c_uint64)
Library.declare("soyokaze_varint_max_size", c_size_t)
Library.declare("soyokaze_varint_len", c_size_t, c_uint64)
Library.declare("soyokaze_varint_encode", Buffer, c_uint64)
Library.declare("soyokaze_varint_decode", c_bool, c_char_p, c_size_t, POINTER(c_uint64), POINTER(c_size_t))
Library.declare("soyokaze_varint_only", c_int32, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_uint64), POINTER(c_void_p))
Library.declare("soyokaze_quic_stream_step", c_uint64)
Library.declare("soyokaze_quic_stream_is_bidi", c_bool, c_uint64)
Library.declare("soyokaze_quic_stream_is_uni", c_bool, c_uint64)
Library.declare("soyokaze_quic_stream_client_initiated", c_bool, c_uint64)
Library.declare("soyokaze_quic_stream_first_bidi", c_uint64, c_int32)
Library.declare("soyokaze_quic_stream_first_uni", c_uint64, c_int32)
Library.declare("soyokaze_quic_handshake_negotiated", c_int32, c_char_p, c_size_t, POINTER(c_int32), c_size_t, POINTER(c_int32), POINTER(c_void_p))
Library.declare("soyokaze_quic_handshake_security", Security, c_uint32)

Library.declare("soyokaze_h1_limits_default", H1Limits)
Library.declare("soyokaze_h1_limits_of", H1Limits, POINTER(Limits))
Library.declare("soyokaze_h1_token", c_uint8)
Library.declare("soyokaze_h1_field", c_uint8)
Library.declare("soyokaze_h1_octet_table", Slice)
Library.declare("soyokaze_h1_is_control", c_bool, c_uint8)
Library.declare("soyokaze_h1_is_token", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_h1_keep_alive", c_bool, c_void_p, c_int32)
Library.declare("soyokaze_h1_start_line_encode", Buffer, c_void_p)
Library.declare("soyokaze_h1_start_line_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_h1_start_line_error_status", c_uint16, c_char_p, c_size_t)
Library.declare("soyokaze_h1_version_parse", c_int32, c_char_p, c_size_t, POINTER(c_int32), POINTER(c_void_p))
Library.declare("soyokaze_h1_field_encode", Buffer, c_char_p, c_size_t, c_char_p, c_size_t, c_int32)
Library.declare("soyokaze_h1_field_encode_all", Buffer, c_void_p, c_int32)
Library.declare("soyokaze_h1_field_size", c_uint64, c_void_p)
Library.declare("soyokaze_h1_field_parse", c_int32, c_char_p, c_size_t, POINTER(Buffer), POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_h1_field_parse_block", c_int32, c_char_p, c_size_t, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_h1_field_block_end", c_bool, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_size_t), POINTER(c_size_t))
Library.declare("soyokaze_h1_chunk_encode", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_h1_chunk_parse_size", c_int32, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_h1_chunk_decode", c_int32, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_size_t), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_h1_body_length", c_int32, c_void_p, c_int32, POINTER(c_int32), POINTER(c_uint64), POINTER(c_void_p))
Library.declare("soyokaze_h1_content_length", c_int32, c_char_p, c_size_t, POINTER(c_uint64), POINTER(c_void_p))
Library.declare("soyokaze_h1_decimal", Buffer, c_uint64)
Library.declare("soyokaze_h1_hexadecimal", Buffer, c_uint64)

Library.declare("soyokaze_h2_limits_default", H2Limits)
Library.declare("soyokaze_h2_limits_of", H2Limits, POINTER(Limits))
Library.declare("soyokaze_h2_preface", Slice)
Library.declare("soyokaze_h2_flag_end_stream", c_uint8)
Library.declare("soyokaze_h2_flag_ack", c_uint8)
Library.declare("soyokaze_h2_flag_end_headers", c_uint8)
Library.declare("soyokaze_h2_flag_padded", c_uint8)
Library.declare("soyokaze_h2_flag_priority", c_uint8)
Library.declare("soyokaze_h2_frame_type_known", c_bool, c_uint8)
Library.declare("soyokaze_h2_frame_type_streamed", c_int32, c_int32)
Library.declare("soyokaze_h2_header_size", c_size_t)
Library.declare("soyokaze_h2_header_encode", Buffer, H2FrameHeader)
Library.declare("soyokaze_h2_header_decode", c_bool, c_char_p, c_size_t, POINTER(H2FrameHeader), POINTER(c_uint32))
Library.declare("soyokaze_h2_frame_data", c_void_p, c_uint64, c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_headers", c_void_p, c_uint64, c_bool, c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_priority", c_void_p, c_uint64, c_uint64, c_bool, c_uint8)
Library.declare("soyokaze_h2_frame_rst_stream", c_void_p, c_uint64, c_uint32)
Library.declare("soyokaze_h2_frame_settings", c_void_p, c_bool, POINTER(H2Parameter), c_size_t)
Library.declare("soyokaze_h2_frame_push_promise", c_void_p, c_uint64, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_ping", c_void_p, c_bool, c_char_p)
Library.declare("soyokaze_h2_frame_goaway", c_void_p, c_uint64, c_uint32, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_window_update", c_void_p, c_uint64, c_uint32)
Library.declare("soyokaze_h2_frame_continuation", c_void_p, c_uint64, c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_priority_update", c_void_p, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_h2_frame_free", None, c_void_p)
Library.declare("soyokaze_h2_frame_kind", c_int32, c_void_p)
Library.declare("soyokaze_h2_frame_stream_id", c_uint64, c_void_p)
Library.declare("soyokaze_h2_frame_flags", c_uint8, c_void_p)
Library.declare("soyokaze_h2_frame_bytes", Slice, c_void_p)
Library.declare("soyokaze_h2_frame_error_code", c_int64, c_void_p)
Library.declare("soyokaze_h2_frame_other_stream_id", c_int64, c_void_p)
Library.declare("soyokaze_h2_frame_increment", c_int64, c_void_p)
Library.declare("soyokaze_h2_frame_weight", c_int32, c_void_p)
Library.declare("soyokaze_h2_frame_exclusive", c_bool, c_void_p)
Library.declare("soyokaze_h2_frame_parameter_count", c_size_t, c_void_p)
Library.declare("soyokaze_h2_frame_parameter", H2Parameter, c_void_p, c_size_t)
Library.declare("soyokaze_h2_frame_encode", Buffer, c_void_p)
Library.declare("soyokaze_h2_frame_payload", Buffer, c_void_p)
Library.declare("soyokaze_h2_frame_decode", c_int32, c_char_p, c_size_t, c_uint32, POINTER(c_void_p), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_h2_settings_default", H2Settings)
Library.declare("soyokaze_h2_settings_peer", H2Settings)
Library.declare("soyokaze_h2_settings_parameter_count", c_size_t, POINTER(H2Settings))
Library.declare("soyokaze_h2_settings_parameter", H2Parameter, POINTER(H2Settings), c_size_t)
Library.declare("soyokaze_h2_settings_apply", c_int32, POINTER(H2Settings), c_uint16, c_uint32, POINTER(c_int64), POINTER(c_void_p))
Library.declare("soyokaze_h2_setting_header_table_size", c_uint16)
Library.declare("soyokaze_h2_setting_enable_push", c_uint16)
Library.declare("soyokaze_h2_setting_max_concurrent_streams", c_uint16)
Library.declare("soyokaze_h2_setting_initial_window_size", c_uint16)
Library.declare("soyokaze_h2_setting_max_frame_size", c_uint16)
Library.declare("soyokaze_h2_setting_max_header_list_size", c_uint16)
Library.declare("soyokaze_h2_setting_enable_connect_protocol", c_uint16)
Library.declare("soyokaze_h2_setting_no_rfc7540_priorities", c_uint16)
Library.declare("soyokaze_h2_default_initial_window_size", c_uint32)
Library.declare("soyokaze_h2_default_max_frame_size", c_uint32)
Library.declare("soyokaze_h2_maximum_frame_size", c_uint32)
Library.declare("soyokaze_h2_maximum_window_size", c_uint32)
Library.declare("soyokaze_h2_error_code_name", Slice, c_uint32)

Library.declare("soyokaze_h3_limits_default", H3Limits)
Library.declare("soyokaze_h3_limits_of", H3Limits, POINTER(Limits))
Library.declare("soyokaze_h3_stream_kind_code", c_int64, c_int32)
Library.declare("soyokaze_h3_stream_kind_from_code", c_int32, c_uint64)
Library.declare("soyokaze_h3_frame_type_known", c_bool, c_uint64)
Library.declare("soyokaze_h3_reserved_frame_count", c_size_t)
Library.declare("soyokaze_h3_reserved_frame", c_int64, c_size_t)
Library.declare("soyokaze_h3_frame_data", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_h3_frame_headers", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_h3_frame_cancel_push", c_void_p, c_uint64)
Library.declare("soyokaze_h3_frame_settings", c_void_p, POINTER(H3Parameter), c_size_t)
Library.declare("soyokaze_h3_frame_push_promise", c_void_p, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_h3_frame_goaway", c_void_p, c_uint64)
Library.declare("soyokaze_h3_frame_max_push_id", c_void_p, c_uint64)
Library.declare("soyokaze_h3_frame_priority_update", c_void_p, c_bool, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_h3_frame_free", None, c_void_p)
Library.declare("soyokaze_h3_frame_kind", c_int32, c_void_p)
Library.declare("soyokaze_h3_frame_bytes", Slice, c_void_p)
Library.declare("soyokaze_h3_frame_id", c_int64, c_void_p)
Library.declare("soyokaze_h3_frame_parameter_count", c_size_t, c_void_p)
Library.declare("soyokaze_h3_frame_parameter", H3Parameter, c_void_p, c_size_t)
Library.declare("soyokaze_h3_frame_payload_len", c_size_t, c_void_p)
Library.declare("soyokaze_h3_frame_encode", Buffer, c_void_p)
Library.declare("soyokaze_h3_frame_payload", Buffer, c_void_p)
Library.declare("soyokaze_h3_frame_decode", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_h3_settings_default", H3Settings)
Library.declare("soyokaze_h3_settings_peer", H3Settings)
Library.declare("soyokaze_h3_settings_parameter_count", c_size_t, POINTER(H3Settings))
Library.declare("soyokaze_h3_settings_parameter", H3Parameter, POINTER(H3Settings), c_size_t)
Library.declare("soyokaze_h3_settings_apply", c_int32, POINTER(H3Settings), c_uint64, c_uint64, POINTER(c_void_p))
Library.declare("soyokaze_h3_setting_qpack_max_table_capacity", c_uint64)
Library.declare("soyokaze_h3_setting_max_field_section_size", c_uint64)
Library.declare("soyokaze_h3_setting_qpack_blocked_streams", c_uint64)
Library.declare("soyokaze_h3_setting_enable_connect_protocol", c_uint64)
Library.declare("soyokaze_h3_setting_h3_datagram", c_uint64)
Library.declare("soyokaze_h3_reserved_setting_count", c_size_t)
Library.declare("soyokaze_h3_reserved_setting", c_int64, c_size_t)
Library.declare("soyokaze_h3_error_code_name", Slice, c_uint64)

# ------------------------------------------------------------------ helpers
Library.declare("soyokaze_octets_inline", c_size_t)
Library.declare("soyokaze_octets_new", c_void_p)
Library.declare("soyokaze_octets_from_slice", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_octets_free", None, c_void_p)
Library.declare("soyokaze_octets_bytes", Slice, c_void_p)
Library.declare("soyokaze_octets_to_str", Slice, c_void_p)
Library.declare("soyokaze_octets_len", c_size_t, c_void_p)
Library.declare("soyokaze_octets_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_octets_is_inline", c_bool, c_void_p)
Library.declare("soyokaze_octets_make_ascii_lowercase", c_bool, c_void_p)
Library.declare("soyokaze_octets_into_vec", Buffer, c_void_p)
Library.declare("soyokaze_octets_equals", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_octets_compare", c_int32, c_void_p, c_void_p)
Library.declare("soyokaze_text_inline", c_size_t)
Library.declare("soyokaze_text_new", c_void_p)
Library.declare("soyokaze_text_from_utf8", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_text_from_utf8_lossy", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_text_from_ascii_lowercase", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_text_free", None, c_void_p)
Library.declare("soyokaze_text_bytes", Slice, c_void_p)
Library.declare("soyokaze_text_len", c_size_t, c_void_p)
Library.declare("soyokaze_text_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_text_is_inline", c_bool, c_void_p)
Library.declare("soyokaze_text_make_ascii_lowercase", c_bool, c_void_p)
Library.declare("soyokaze_text_into_bytes", Buffer, c_void_p)
Library.declare("soyokaze_text_equals", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_text_compare", c_int32, c_void_p, c_void_p)

Library.declare("soyokaze_scan_lanes", c_size_t)
Library.declare("soyokaze_scan_low", c_uint64)
Library.declare("soyokaze_scan_high", c_uint64)
Library.declare("soyokaze_scan_holds_zero", c_uint64, c_uint64)
Library.declare("soyokaze_scan_holds_less", c_uint64, c_uint64, c_uint64)
Library.declare("soyokaze_scan_marks_zero", c_uint64, c_uint64)
Library.declare("soyokaze_scan_word_at", c_uint64, c_char_p, c_size_t, c_size_t)
Library.declare("soyokaze_scan_find", c_ssize_t, c_char_p, c_size_t, c_uint8)
Library.declare("soyokaze_scan_copy", c_bool, POINTER(c_uint8), c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_scan_same", c_bool, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_scan_value_control", c_uint8)
Library.declare("soyokaze_scan_value_obs_text", c_uint8)
Library.declare("soyokaze_scan_classify_field_value", c_uint8, c_char_p, c_size_t)
Library.declare("soyokaze_scan_is_field_value", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_scan_all_in_class", c_bool, c_char_p, c_size_t, c_char_p, c_uint8)

Library.declare("soyokaze_timeout_armed", c_bool, c_double)
Library.declare("soyokaze_timeout_nanos", c_int64, c_double)
Library.declare("soyokaze_elapsed_message", Buffer, c_double)
Library.declare("soyokaze_elapsed_status", c_int32)

Library.declare("soyokaze_percent_hex_value", c_int32, c_uint8)
Library.declare("soyokaze_percent_form_safe", c_bool, c_uint8)
Library.declare("soyokaze_percent_decode", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_percent_encode", Buffer, c_char_p, c_size_t, PERCENT_KEEP, c_void_p)
Library.declare("soyokaze_form_decode_part", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_form_encode_part", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_form_build", Buffer, POINTER(Slice), POINTER(Slice), c_size_t)
Library.declare("soyokaze_form_extend", Buffer, c_char_p, c_size_t, POINTER(Slice), POINTER(Slice), c_size_t)
Library.declare("soyokaze_punycode_encode", c_bool, c_char_p, c_size_t, POINTER(Buffer))
Library.declare("soyokaze_punycode_digit", c_uint8, c_uint32)
Library.declare("soyokaze_base64_error_message", Slice, c_int32)
Library.declare("soyokaze_base64_alphabet", Slice)
Library.declare("soyokaze_base64_pad", c_uint8)
Library.declare("soyokaze_base64_invalid", c_uint8)
Library.declare("soyokaze_base64_values", Slice)
Library.declare("soyokaze_base64_symbol", c_uint8, c_uint8)
Library.declare("soyokaze_base64_value", c_int32, c_uint8)
Library.declare("soyokaze_base64_encoded_len", c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_base64_sextets", c_bool, c_char_p, c_size_t, POINTER(c_uint32), POINTER(c_int32), POINTER(c_uint64))
Library.declare("soyokaze_base64_encode", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_base64_decode", c_bool, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_int32), POINTER(c_uint64))

Library.declare("soyokaze_sha1_block_size", c_size_t)
Library.declare("soyokaze_sha1_digest_size", c_size_t)
Library.declare("soyokaze_sha1_initial_state", POINTER(c_uint32))
Library.declare("soyokaze_sha1_constants", POINTER(c_uint32))
Library.declare("soyokaze_sha1", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_sha1_new", c_void_p)
Library.declare("soyokaze_sha1_free", None, c_void_p)
Library.declare("soyokaze_sha1_update", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_sha1_compress", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_sha1_finish", c_bool, c_void_p, POINTER(Buffer))

Library.declare("soyokaze_huffman_error_message", Slice, c_int32)
Library.declare("soyokaze_huffman_eos", c_uint16)
Library.declare("soyokaze_huffman_table_len", c_size_t)
Library.declare("soyokaze_huffman_symbol", HuffmanSymbol, c_size_t)
Library.declare("soyokaze_huffman_encoded_len", c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_huffman_encode", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_huffman_decode", c_bool, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_int32))

Library.declare("soyokaze_fields_error_message", Slice, c_int32)
Library.declare("soyokaze_field_overhead", c_size_t)
Library.declare("soyokaze_field_sensitive_count", c_size_t)
Library.declare("soyokaze_field_sensitive_name", Slice, c_size_t)
Library.declare("soyokaze_field_size", c_size_t, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_field_is_sensitive", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_fields_new", c_void_p)
Library.declare("soyokaze_fields_append", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_fields_free", None, c_void_p)
Library.declare("soyokaze_fields_count", c_size_t, c_void_p)
Library.declare("soyokaze_fields_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_fields_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_fields_never_indexed", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_fields_set_never_indexed", c_bool, c_void_p, c_size_t, c_bool)

Library.declare("soyokaze_integer_limit", c_uint64, c_uint8)
Library.declare("soyokaze_integer_encode", Buffer, c_uint64, c_uint8, c_uint8)
Library.declare("soyokaze_integer_decode", c_bool, c_char_p, c_size_t, c_uint8, POINTER(c_uint64), POINTER(c_size_t), POINTER(c_int32))
Library.declare("soyokaze_string_prefers_huffman", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_string_max_prefix_bits", c_uint8)
Library.declare("soyokaze_string_encode", Buffer, c_char_p, c_size_t, c_uint8, c_uint8, c_bool)
Library.declare("soyokaze_string_encode_shorter", Buffer, c_char_p, c_size_t, c_uint8, c_uint8)
Library.declare("soyokaze_string_decode", c_bool, c_char_p, c_size_t, c_uint8, POINTER(Buffer), POINTER(c_size_t), POINTER(c_int32))
Library.declare("soyokaze_static_index_lookup", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_int64), POINTER(c_int64))

Library.declare("soyokaze_hpack_default_capacity", c_size_t)
Library.declare("soyokaze_hpack_default_capacity_limit", c_size_t)
Library.declare("soyokaze_hpack_default_max_decoded_size", c_size_t)
Library.declare("soyokaze_hpack_static_count", c_size_t)
Library.declare("soyokaze_hpack_static_base", c_size_t)
Library.declare("soyokaze_hpack_static_name", Slice, c_size_t)
Library.declare("soyokaze_hpack_static_value", Slice, c_size_t)
Library.declare("soyokaze_hpack_static_index", c_void_p)
Library.declare("soyokaze_hpack_static_find", c_bool, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_bool))
Library.declare("soyokaze_hpack_table_size", c_size_t, c_void_p)
Library.declare("soyokaze_hpack_table_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_hpack_table_len", c_size_t, c_void_p)
Library.declare("soyokaze_hpack_table_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_hpack_table_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_table_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_table_find", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_bool))
Library.declare("soyokaze_hpack_encoder_new", c_void_p)
Library.declare("soyokaze_hpack_encoder_free", None, c_void_p)
Library.declare("soyokaze_hpack_encoder_set_max_capacity", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_encoder_set_capacity_limit", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_encoder_capacity_limit", c_size_t, c_void_p)
Library.declare("soyokaze_hpack_encoder_max_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_hpack_encoder_table", c_void_p, c_void_p)
Library.declare("soyokaze_hpack_encoder_reference", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_size_t), POINTER(c_bool))
Library.declare("soyokaze_hpack_encode", Buffer, c_void_p, POINTER(Field), c_size_t)
Library.declare("soyokaze_hpack_encode_field", Buffer, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_hpack_decoder_new", c_void_p)
Library.declare("soyokaze_hpack_decoder_free", None, c_void_p)
Library.declare("soyokaze_hpack_decoder_set_max_decoded_size", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_decoder_set_max_capacity", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_hpack_decoder_table", c_void_p, c_void_p)
Library.declare("soyokaze_hpack_decoder_resolve", c_bool, c_void_p, c_uint64, POINTER(Slice), POINTER(Slice))
Library.declare("soyokaze_hpack_decode", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_hpack_encode_fields", Buffer, c_void_p, c_void_p)

Library.declare("soyokaze_qpack_default_capacity", c_size_t)
Library.declare("soyokaze_qpack_default_capacity_limit", c_size_t)
Library.declare("soyokaze_qpack_default_max_outstanding_sections", c_size_t)
Library.declare("soyokaze_qpack_default_max_instruction_size", c_size_t)
Library.declare("soyokaze_qpack_default_idle_capacity", c_size_t)
Library.declare("soyokaze_qpack_default_max_capacity", c_size_t)
Library.declare("soyokaze_qpack_default_max_decoded_size", c_size_t)
Library.declare("soyokaze_qpack_default_max_blocked_streams", c_size_t)
Library.declare("soyokaze_qpack_static_count", c_size_t)
Library.declare("soyokaze_qpack_static_base", c_size_t)
Library.declare("soyokaze_qpack_static_name", Slice, c_size_t)
Library.declare("soyokaze_qpack_static_value", Slice, c_size_t)
Library.declare("soyokaze_qpack_static_index", c_void_p)
Library.declare("soyokaze_qpack_static_find", c_bool, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_uint64), POINTER(c_bool))
Library.declare("soyokaze_qpack_table_size", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_table_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_table_len", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_table_is_empty", c_bool, c_void_p)
Library.declare("soyokaze_qpack_table_inserted_count", c_uint64, c_void_p)
Library.declare("soyokaze_qpack_table_name", Slice, c_void_p, c_uint64)
Library.declare("soyokaze_qpack_table_value", Slice, c_void_p, c_uint64)
Library.declare("soyokaze_qpack_table_fits", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_qpack_table_relative", c_int64, c_void_p, c_uint64)
Library.declare("soyokaze_qpack_table_indexed", c_int64, c_void_p, c_uint64, c_uint64)
Library.declare("soyokaze_qpack_table_post_base", c_int64, c_void_p, c_uint64, c_uint64)
Library.declare("soyokaze_qpack_table_find", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_uint64), POINTER(c_bool))
Library.declare("soyokaze_qpack_table_probe", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_uint64, POINTER(c_uint64), POINTER(c_bool), POINTER(c_bool))
Library.declare("soyokaze_qpack_prefix_max_entries", c_uint64, c_size_t)
Library.declare("soyokaze_qpack_prefix_relative", c_uint64, c_uint64, c_uint64)
Library.declare("soyokaze_qpack_prefix_encode_insert_count", c_uint64, c_uint64, c_size_t)
Library.declare("soyokaze_qpack_prefix_decode_insert_count", c_bool, c_uint64, c_uint64, c_size_t, POINTER(c_uint64))
Library.declare("soyokaze_qpack_encoder_instruction_set_capacity", c_void_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_instruction_insert_with_name_reference", c_void_p, c_bool, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_instruction_insert_with_literal_name", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_instruction_duplicate", c_void_p, c_uint64)
Library.declare("soyokaze_qpack_encoder_instruction_free", None, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_kind", c_int32, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_from_static", c_bool, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_index", c_uint64, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_name", Slice, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_value", Slice, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_encode", Buffer, c_void_p)
Library.declare("soyokaze_qpack_encoder_instruction_decode", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_qpack_decoder_instruction_section_acknowledgment", c_void_p, c_uint64)
Library.declare("soyokaze_qpack_decoder_instruction_stream_cancellation", c_void_p, c_uint64)
Library.declare("soyokaze_qpack_decoder_instruction_insert_count_increment", c_void_p, c_uint64)
Library.declare("soyokaze_qpack_decoder_instruction_free", None, c_void_p)
Library.declare("soyokaze_qpack_decoder_instruction_kind", c_int32, c_void_p)
Library.declare("soyokaze_qpack_decoder_instruction_stream_id", c_uint64, c_void_p)
Library.declare("soyokaze_qpack_decoder_instruction_increment", c_uint64, c_void_p)
Library.declare("soyokaze_qpack_decoder_instruction_encode", Buffer, c_void_p)
Library.declare("soyokaze_qpack_decoder_instruction_decode", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_qpack_encoder_new", c_void_p)
Library.declare("soyokaze_qpack_encoder_free", None, c_void_p)
Library.declare("soyokaze_qpack_encoder_set_max_capacity", c_bool, c_void_p, c_size_t, POINTER(Buffer))
Library.declare("soyokaze_qpack_encoder_set_capacity_limit", c_bool, c_void_p, c_size_t, POINTER(Buffer))
Library.declare("soyokaze_qpack_encoder_set_max_outstanding_sections", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_set_max_instruction_size", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_set_idle_capacity", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_encoder_capacity_limit", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_encoder_max_capacity", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_encoder_outstanding", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_encoder_known_received_count", c_uint64, c_void_p)
Library.declare("soyokaze_qpack_encoder_table", c_void_p, c_void_p)
Library.declare("soyokaze_qpack_encoder_reference", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_bool), POINTER(c_uint64), POINTER(c_bool))
Library.declare("soyokaze_qpack_encoder_queue", c_bool, c_void_p, POINTER(c_void_p), c_size_t)
Library.declare("soyokaze_qpack_encoder_stream", Slice, c_void_p)
Library.declare("soyokaze_qpack_encoder_take_stream", Buffer, c_void_p)
Library.declare("soyokaze_qpack_encoder_reclaim_stream", c_bool, c_void_p, Buffer)
Library.declare("soyokaze_qpack_encode", c_bool, c_void_p, c_uint64, POINTER(Field), c_size_t, POINTER(Buffer), POINTER(Buffer))
Library.declare("soyokaze_qpack_encoder_on_decoder_instructions", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_qpack_encoder_on_decoder_instruction", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_qpack_encoder_cancel", c_bool, c_void_p, c_uint64)
Library.declare("soyokaze_qpack_encode_fields", c_bool, c_void_p, c_uint64, c_void_p, POINTER(Buffer), POINTER(Buffer))
Library.declare("soyokaze_qpack_decoder_new", c_void_p)
Library.declare("soyokaze_qpack_decoder_free", None, c_void_p)
Library.declare("soyokaze_qpack_decoder_set_max_decoded_size", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_decoder_set_max_capacity", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_decoder_set_max_instruction_size", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_decoder_set_max_blocked_streams", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_decoder_set_idle_capacity", c_bool, c_void_p, c_size_t)
Library.declare("soyokaze_qpack_decoder_blocked", c_size_t, c_void_p)
Library.declare("soyokaze_qpack_decoder_unblocked", Buffer, c_void_p)
Library.declare("soyokaze_qpack_decoder_cancel", c_bool, c_void_p, c_uint64)
Library.declare("soyokaze_qpack_decoder_table", c_void_p, c_void_p)
Library.declare("soyokaze_qpack_decoder_resolve", c_bool, c_void_p, c_bool, c_uint64, c_uint64, POINTER(Buffer), POINTER(Buffer))
Library.declare("soyokaze_qpack_decoder_resolve_name", Buffer, c_void_p, c_bool, c_uint64, c_uint64)
Library.declare("soyokaze_qpack_decoder_queue", c_bool, c_void_p, POINTER(c_void_p), c_size_t)
Library.declare("soyokaze_qpack_decoder_stream", Slice, c_void_p)
Library.declare("soyokaze_qpack_decoder_take_stream", Buffer, c_void_p)
Library.declare("soyokaze_qpack_decoder_reclaim_stream", c_bool, c_void_p, Buffer)
Library.declare("soyokaze_qpack_decoder_on_encoder_instructions", c_int32, c_void_p, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_qpack_decoder_on_encoder_instruction", c_int32, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_qpack_decode", c_int32, c_void_p, c_uint64, c_char_p, c_size_t, POINTER(c_void_p), POINTER(Buffer), POINTER(c_void_p))

# ------------------------------------- md5, sha256, auth, proxy, altsvc, sse
# Declared together, after the rest, as the header declares each in its own
# section; the two structs they pass by value are here with them.

class AltSvcLimits(Record):
    """The ceilings of an Alt-Svc cache: ``soyokaze_altsvc_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("max_origins", c_size_t), ("max_per_origin", c_size_t)]

class EventLimits(Record):
    """How much one event stream may hold: ``soyokaze_event_limits_t``."""

    _fields_: ClassVar[Sequence[Tuple[str, Any]]] = [("max_line", c_size_t), ("max_event", c_size_t)]

# Any: as ON_REQUEST above.
PROXY_LOOKUP: Any = CFUNCTYPE(c_bool, c_void_p, POINTER(c_uint8), c_size_t, POINTER(Slice))

Library.declare("soyokaze_md5_block_size", c_size_t)
Library.declare("soyokaze_md5_digest_size", c_size_t)
Library.declare("soyokaze_md5_initial_state", POINTER(c_uint32))
Library.declare("soyokaze_md5_constants", POINTER(c_uint32))
Library.declare("soyokaze_md5", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_md5_new", c_void_p)
Library.declare("soyokaze_md5_free", None, c_void_p)
Library.declare("soyokaze_md5_update", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_md5_compress", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_md5_finish", c_bool, c_void_p, POINTER(Buffer))

Library.declare("soyokaze_sha256_block_size", c_size_t)
Library.declare("soyokaze_sha256_digest_size", c_size_t)
Library.declare("soyokaze_sha256_initial_state", POINTER(c_uint32))
Library.declare("soyokaze_sha256_constants", POINTER(c_uint32))
Library.declare("soyokaze_sha256", Buffer, c_char_p, c_size_t)
Library.declare("soyokaze_sha256_new", c_void_p)
Library.declare("soyokaze_sha256_free", None, c_void_p)
Library.declare("soyokaze_sha256_update", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_sha256_compress", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_sha256_finish", c_bool, c_void_p, POINTER(Buffer))

Library.declare("soyokaze_challenge_max_challenges", c_size_t)
Library.declare("soyokaze_challenge_max_params", c_size_t)
Library.declare("soyokaze_challenges_parse", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_challenges_free", None, c_void_p)
Library.declare("soyokaze_challenges_count", c_size_t, c_void_p)
Library.declare("soyokaze_challenges_get", c_void_p, c_void_p, c_size_t)
Library.declare("soyokaze_challenge_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_challenge_free", None, c_void_p)
Library.declare("soyokaze_challenge_append_param", c_bool, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_challenge_scheme", Slice, c_void_p)
Library.declare("soyokaze_challenge_token68", Slice, c_void_p)
Library.declare("soyokaze_challenge_param_count", c_size_t, c_void_p)
Library.declare("soyokaze_challenge_param_name", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_challenge_param_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_challenge_param", Slice, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_challenge_preferred", c_bool, POINTER(c_void_p), c_size_t, POINTER(c_size_t))
Library.declare("soyokaze_credentials_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_credentials_free", None, c_void_p)
Library.declare("soyokaze_credentials_username", Slice, c_void_p)
Library.declare("soyokaze_credentials_password", Slice, c_void_p)
Library.declare("soyokaze_credentials_basic", c_int32, c_void_p, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_digest_algorithm_parse", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_digest_algorithm_name", Slice, c_int32)
Library.declare("soyokaze_digest_algorithm_is_session", c_bool, c_int32)
Library.declare("soyokaze_digest_algorithm_strength", c_uint8, c_int32)
Library.declare("soyokaze_digest_algorithm_digest", Buffer, c_int32, POINTER(Slice), c_size_t)
Library.declare("soyokaze_digest_cnonce_size", c_size_t)
Library.declare("soyokaze_digest_cnonce", c_int32, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_digest_from_challenge", c_int32, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_digest_free", None, c_void_p)
Library.declare("soyokaze_digest_realm", Slice, c_void_p)
Library.declare("soyokaze_digest_nonce", Slice, c_void_p)
Library.declare("soyokaze_digest_opaque", Slice, c_void_p)
Library.declare("soyokaze_digest_charset", Slice, c_void_p)
Library.declare("soyokaze_digest_algorithm", c_int32, c_void_p)
Library.declare("soyokaze_digest_qop_count", c_size_t, c_void_p)
Library.declare("soyokaze_digest_qop", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_digest_userhash", c_bool, c_void_p)
Library.declare("soyokaze_digest_stale", c_bool, c_void_p)
Library.declare("soyokaze_digest_authorization", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_uint32, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_void_p))

Library.declare("soyokaze_proxy_scheme_from_name", c_int32, c_char_p, c_size_t)
Library.declare("soyokaze_proxy_scheme_name", Slice, c_int32)
Library.declare("soyokaze_proxy_scheme_default_port", c_uint16, c_int32)
Library.declare("soyokaze_proxy_scheme_resolves_remotely", c_bool, c_int32)
Library.declare("soyokaze_proxy_credentials_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_proxy_credentials_from_userinfo", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_credentials_free", None, c_void_p)
Library.declare("soyokaze_proxy_credentials_username", Slice, c_void_p)
Library.declare("soyokaze_proxy_credentials_password", Slice, c_void_p)
Library.declare("soyokaze_proxy_credentials_basic", c_int32, c_void_p, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_proxy_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_new", c_void_p, c_int32, c_char_p, c_size_t, c_uint16, c_void_p)
Library.declare("soyokaze_proxy_free", None, c_void_p)
Library.declare("soyokaze_proxy_scheme", c_int32, c_void_p)
Library.declare("soyokaze_proxy_host", Slice, c_void_p)
Library.declare("soyokaze_proxy_port", c_uint16, c_void_p)
Library.declare("soyokaze_proxy_credentials", c_void_p, c_void_p)
Library.declare("soyokaze_proxy_authorization", Buffer, c_void_p)
Library.declare("soyokaze_proxy_target_max_name", c_size_t)
Library.declare("soyokaze_proxy_target_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_target_free", None, c_void_p)
Library.declare("soyokaze_proxy_target_is_ip", c_bool, c_void_p)
Library.declare("soyokaze_proxy_target_host", Buffer, c_void_p)
Library.declare("soyokaze_proxy_target_authority", Buffer, c_void_p, c_uint16)
Library.declare("soyokaze_proxy_target_is_name", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_proxy_target_parse_port", c_bool, c_char_p, c_size_t, POINTER(c_uint16))
Library.declare("soyokaze_no_proxy_max_entries", c_size_t)
Library.declare("soyokaze_no_proxy_parse", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_no_proxy_free", None, c_void_p)
Library.declare("soyokaze_no_proxy_count", c_size_t, c_void_p)
Library.declare("soyokaze_no_proxy_matches", c_bool, c_void_p, c_char_p, c_size_t, c_uint16)
Library.declare("soyokaze_proxy_environment_variable", Slice, c_int32, c_size_t)
Library.declare("soyokaze_proxy_environment_read", c_int32, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_environment_from_lookup", c_int32, PROXY_LOOKUP, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_environment_new", c_void_p, c_void_p, c_void_p, c_void_p, c_void_p)
Library.declare("soyokaze_proxy_environment_free", None, c_void_p)
Library.declare("soyokaze_proxy_environment_http", c_void_p, c_void_p)
Library.declare("soyokaze_proxy_environment_https", c_void_p, c_void_p)
Library.declare("soyokaze_proxy_environment_all", c_void_p, c_void_p)
Library.declare("soyokaze_proxy_environment_no_proxy", c_void_p, c_void_p)
Library.declare("soyokaze_proxy_environment_select", c_void_p, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_uint16)

Library.declare("soyokaze_altsvc_limits_default", AltSvcLimits)
Library.declare("soyokaze_alt_service_default_max_age", c_uint64)
Library.declare("soyokaze_altsvc_max_alternatives", c_size_t)
Library.declare("soyokaze_altsvc_cache_max_age", c_uint64)
Library.declare("soyokaze_alt_service_parse", c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_alt_service_new", c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_uint16, c_uint64, c_bool)
Library.declare("soyokaze_alt_service_free", None, c_void_p)
Library.declare("soyokaze_alt_service_protocol", Slice, c_void_p)
Library.declare("soyokaze_alt_service_host", Slice, c_void_p)
Library.declare("soyokaze_alt_service_port", c_uint16, c_void_p)
Library.declare("soyokaze_alt_service_max_age", c_uint64, c_void_p)
Library.declare("soyokaze_alt_service_persist", c_bool, c_void_p)
Library.declare("soyokaze_alt_service_same", c_bool, c_void_p, c_void_p)
Library.declare("soyokaze_alt_service_alt_used", Buffer, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_altsvc_parse", c_int32, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_altsvc_new_clear", c_void_p)
Library.declare("soyokaze_altsvc_new_services", c_void_p, POINTER(c_void_p), c_size_t)
Library.declare("soyokaze_altsvc_free", None, c_void_p)
Library.declare("soyokaze_altsvc_aged", c_bool, c_void_p, c_uint64)
Library.declare("soyokaze_altsvc_is_clear", c_bool, c_void_p)
Library.declare("soyokaze_altsvc_count", c_size_t, c_void_p)
Library.declare("soyokaze_altsvc_get", c_void_p, c_void_p, c_size_t)
Library.declare("soyokaze_altsvc_cache_new", c_void_p, POINTER(AltSvcLimits))
Library.declare("soyokaze_altsvc_cache_free", None, c_void_p)
Library.declare("soyokaze_altsvc_cache_limits", AltSvcLimits, c_void_p)
Library.declare("soyokaze_altsvc_cache_learn", c_bool, c_void_p, c_char_p, c_size_t, c_void_p)
Library.declare("soyokaze_altsvc_cache_lookup", c_void_p, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_altsvc_cache_forget", c_bool, c_void_p, c_char_p, c_size_t, c_void_p)
Library.declare("soyokaze_altsvc_cache_network_changed", None, c_void_p)
Library.declare("soyokaze_altsvc_cache_prune", None, c_void_p)
Library.declare("soyokaze_altsvc_cache_clear", None, c_void_p)
Library.declare("soyokaze_altsvc_cache_len", c_size_t, c_void_p)

Library.declare("soyokaze_event_limits_default", EventLimits)
Library.declare("soyokaze_event_stream_media_type", Slice)
Library.declare("soyokaze_event_stream_new", c_void_p, POINTER(EventLimits))
Library.declare("soyokaze_event_stream_free", None, c_void_p)
Library.declare("soyokaze_event_stream_push", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_event_stream_finish", None, c_void_p)
Library.declare("soyokaze_event_stream_next_event", c_int32, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_event_stream_last_event_id", Slice, c_void_p)
Library.declare("soyokaze_event_stream_retry", c_bool, c_void_p, POINTER(c_uint64))
Library.declare("soyokaze_event_free", None, c_void_p)
Library.declare("soyokaze_event_type", Slice, c_void_p)
Library.declare("soyokaze_event_data", Slice, c_void_p)
Library.declare("soyokaze_event_id", Slice, c_void_p)

Library.declare("soyokaze_bundled_suffixes_source", Slice)
Library.declare("soyokaze_bundled_suffixes_date", Slice)
Library.declare("soyokaze_bundled_suffixes_sha256", Slice)
Library.declare("soyokaze_bundled_suffixes_available", c_bool)
Library.declare("soyokaze_bundled_suffixes_public_suffix", Slice, c_char_p, c_size_t)
Library.declare("soyokaze_bundled_suffixes_is_public_suffix", c_bool, c_char_p, c_size_t)

Library.declare("soyokaze_byte_ranges_parse", c_int32, c_char_p, c_size_t, c_uint64, c_size_t, POINTER(c_uint64), POINTER(c_size_t))
Library.declare("soyokaze_identity_set_ocsp", c_int32, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_server_reload", c_int32, c_void_p, c_void_p, POINTER(NamedIdentity), c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_message_send_interim", c_int32, c_void_p, c_void_p, c_void_p, POINTER(c_bool), POINTER(c_void_p))

Library.declare("soyokaze_connection_tunnel", c_int32, c_void_p, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_tunnel_read", c_int32, c_void_p, c_void_p, c_void_p, c_size_t, POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_tunnel_write", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_tunnel_shutdown", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_tunnel_free", None, c_void_p)

Library.declare("soyokaze_trusted_proxies_new", c_int32, POINTER(Slice), c_size_t, c_bool, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_trusted_proxies_free", None, c_void_p)
Library.declare("soyokaze_trusted_proxies_set_max_hops", None, c_void_p, c_size_t)
Library.declare("soyokaze_trusted_proxies_set_fields", c_bool, c_void_p, c_uint8)
Library.declare("soyokaze_trusted_proxies_trusts", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_trusted_proxies_resolve", c_void_p, c_void_p, c_void_p)
Library.declare("soyokaze_forwarded_client_free", None, c_void_p)
Library.declare("soyokaze_forwarded_client_address", Buffer, c_void_p)
Library.declare("soyokaze_forwarded_client_port", c_int32, c_void_p)
Library.declare("soyokaze_forwarded_client_proto", Slice, c_void_p)
Library.declare("soyokaze_forwarded_client_host", Slice, c_void_p)
Library.declare("soyokaze_forwarded_client_hops", c_size_t, c_void_p)
Library.declare("soyokaze_forwarded_parse", c_int32, c_char_p, c_size_t, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_forwarded_free", None, c_void_p)
Library.declare("soyokaze_forwarded_count", c_size_t, c_void_p)
Library.declare("soyokaze_forwarded_parameter", Slice, c_void_p, c_size_t, c_int32)

Library.declare("soyokaze_proxy_protocol_default", ProxyProtocol)
Library.declare("soyokaze_proxy_header_parse", c_int32, c_char_p, c_size_t, c_size_t, POINTER(c_void_p), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_proxy_header_new", c_int32, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_proxy_header_free", None, c_void_p)
Library.declare("soyokaze_proxy_header_version", c_uint8, c_void_p)
Library.declare("soyokaze_proxy_header_relayed", c_bool, c_void_p)
Library.declare("soyokaze_proxy_header_source", Buffer, c_void_p)
Library.declare("soyokaze_proxy_header_destination", Buffer, c_void_p)
Library.declare("soyokaze_proxy_header_tlv_count", c_size_t, c_void_p)
Library.declare("soyokaze_proxy_header_tlv_type", c_int32, c_void_p, c_size_t)
Library.declare("soyokaze_proxy_header_tlv_value", Slice, c_void_p, c_size_t)
Library.declare("soyokaze_proxy_header_add_tlv", c_int32, c_void_p, c_uint8, c_char_p, c_size_t)
Library.declare("soyokaze_proxy_header_encode", c_int32, c_void_p, c_uint8, POINTER(Buffer), POINTER(c_void_p))

Library.declare("soyokaze_multipart_limits_default", MultipartLimits)
Library.declare("soyokaze_message_form", c_int32, c_void_p, c_void_p, POINTER(MultipartLimits), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_form_urlencoded", c_int32, c_char_p, c_size_t, POINTER(MultipartLimits), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_form_multipart", c_int32, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(MultipartLimits), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_form_free", None, c_void_p)
Library.declare("soyokaze_form_count", c_size_t, c_void_p)
Library.declare("soyokaze_form_field", Slice, c_void_p, c_size_t, c_int32)
Library.declare("soyokaze_multipart_boundary", Buffer, c_char_p, c_size_t, c_char_p, c_size_t)
Library.declare("soyokaze_multipart_parser_new", c_int32, c_char_p, c_size_t, POINTER(MultipartLimits), POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_multipart_parser_free", None, c_void_p)
Library.declare("soyokaze_multipart_parser_push", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_multipart_parser_finish", c_int32, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_multipart_parser_next_event", c_int32, c_void_p, POINTER(MultipartEvent), POINTER(c_void_p))

Library.declare("soyokaze_priority_default", Priority)
Library.declare("soyokaze_priority_parse", Priority, c_char_p, c_size_t)
Library.declare("soyokaze_priority_merged", Priority, Priority, c_char_p, c_size_t)
Library.declare("soyokaze_priority_of", Priority, c_void_p)
Library.declare("soyokaze_priority_to_field", Buffer, Priority)
Library.declare("soyokaze_connection_prioritize", c_int32, c_void_p, c_void_p, c_uint64, Priority, POINTER(c_bool), POINTER(c_void_p))

Library.declare("soyokaze_capsule_encode", Buffer, c_uint64, c_char_p, c_size_t)
Library.declare("soyokaze_capsule_decode", c_int32, c_char_p, c_size_t, c_uint64, POINTER(c_uint64), POINTER(Slice), POINTER(c_size_t), POINTER(c_void_p))
Library.declare("soyokaze_capsule_protocol_present", c_bool, c_void_p)
Library.declare("soyokaze_capsule_protocol_announce", None, c_void_p)
Library.declare("soyokaze_udp_template_default", Slice)
Library.declare("soyokaze_udp_template_expand", c_int32, c_char_p, c_size_t, c_char_p, c_size_t, c_uint16, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_udp_template_match", c_bool, c_char_p, c_size_t, c_char_p, c_size_t, POINTER(Buffer), POINTER(c_uint16))
Library.declare("soyokaze_client_udp_proxy", c_int32, c_void_p, c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_uint16, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_udp_session_send", c_int32, c_void_p, c_char_p, c_size_t, POINTER(c_void_p))
Library.declare("soyokaze_udp_session_receive", c_int32, c_void_p, c_double, POINTER(Buffer), POINTER(c_void_p))
Library.declare("soyokaze_udp_session_close", c_int32, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_udp_session_interrupt", None, c_void_p)
Library.declare("soyokaze_udp_session_interrupt_send", None, c_void_p)
Library.declare("soyokaze_udp_session_interrupt_receive", None, c_void_p)
Library.declare("soyokaze_udp_session_host", Slice, c_void_p)
Library.declare("soyokaze_udp_session_port", c_uint16, c_void_p)
Library.declare("soyokaze_udp_session_unreliable", c_bool, c_void_p)
Library.declare("soyokaze_udp_session_free", None, c_void_p)
Library.declare("soyokaze_udp_request_message", c_void_p, c_void_p)
Library.declare("soyokaze_udp_request_host", Slice, c_void_p)
Library.declare("soyokaze_udp_request_port", c_uint16, c_void_p)
Library.declare("soyokaze_udp_request_accept", c_int32, c_void_p, POINTER(c_void_p), POINTER(c_void_p))
Library.declare("soyokaze_udp_request_refuse", c_int32, c_void_p, c_uint16, POINTER(c_void_p))
Library.declare("soyokaze_udp_request_free", None, c_void_p)
Library.declare("soyokaze_udp_policy_new", c_void_p)
Library.declare("soyokaze_udp_policy_internet", c_void_p)
Library.declare("soyokaze_udp_policy_add", c_bool, c_void_p, c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_udp_policy_set_allow_internal", None, c_void_p, c_bool)
Library.declare("soyokaze_udp_policy_permits", c_bool, c_void_p, c_char_p, c_size_t)
Library.declare("soyokaze_udp_address_internal", c_bool, c_char_p, c_size_t)
Library.declare("soyokaze_udp_policy_free", None, c_void_p)
Library.declare("soyokaze_udp_forwarder_new", c_void_p, c_void_p, c_double)
Library.declare("soyokaze_udp_forwarder_serve", c_int32, c_void_p, c_void_p, POINTER(c_void_p))
Library.declare("soyokaze_udp_forwarder_free", None, c_void_p)
