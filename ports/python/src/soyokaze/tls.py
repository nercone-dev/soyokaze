"""TLS identities, context details and Encrypted Client Hello.

:class:`Identity` is what a server serves, :class:`TLSConfig` is how either
side's context is tuned, :class:`ECHKeys` is what a server offers ECH with,
and :class:`ECHConfigList` is what a client reads back out of what a server
published — the same parts as the crate's ``tls`` module.
"""

import ctypes
import enum

from typing import ClassVar, Iterable, List, Optional, Sequence, Tuple, Union

from . import ffi
from .errors import Error, InvalidError, TLSError
from .ffi import library
from .types import Message

TLS_VERSION_1_3: int = library.soyokaze_tls_version_1_3()
"""TLS 1.3's wire code, as the library reports it: the version QUIC carries."""

class TLSVersion(int):
    """A TLS protocol version, as the two-octet code that appears on the wire."""

    V1_2: ClassVar["TLSVersion"]
    """TLS 1.2, the oldest version RFC 8996 still permits."""

    V1_3: ClassVar["TLSVersion"]
    """TLS 1.3, which is the version QUIC carries.

    RFC 9001 admits nothing older underneath QUIC version 1.
    """

TLSVersion.V1_2 = TLSVersion(0x0303)
TLSVersion.V1_3 = TLSVersion(TLS_VERSION_1_3)

class TLSCipher(int):
    """A TLS cipher suite, as the two-octet code that appears on the wire."""

    AES_128_GCM_SHA256: ClassVar["TLSCipher"]
    """``TLS_AES_128_GCM_SHA256``, a TLS 1.3 suite (RFC 8446 §B.4)."""

    AES_256_GCM_SHA384: ClassVar["TLSCipher"]
    """``TLS_AES_256_GCM_SHA384``, a TLS 1.3 suite (RFC 8446 §B.4)."""

    CHACHA20_POLY1305_SHA256: ClassVar["TLSCipher"]
    """``TLS_CHACHA20_POLY1305_SHA256``, a TLS 1.3 suite (RFC 8446 §B.4)."""

    TLS13: ClassVar[List[Tuple[str, "TLSCipher"]]]
    """The TLS 1.3 suites BoringSSL implements, by their RFC 8446 names."""

    @classmethod
    def tls13(cls, name: str) -> Optional["TLSCipher"]:
        """The TLS 1.3 suite ``name`` stands for, when it names one."""
        for known, cipher in cls.TLS13:
            if known == name:
                return cipher
        return None

TLSCipher.AES_128_GCM_SHA256 = TLSCipher(0x1301)
TLSCipher.AES_256_GCM_SHA384 = TLSCipher(0x1302)
TLSCipher.CHACHA20_POLY1305_SHA256 = TLSCipher(0x1303)
TLSCipher.TLS13 = [
    ("TLS_AES_128_GCM_SHA256", TLSCipher.AES_128_GCM_SHA256),
    ("TLS_AES_256_GCM_SHA384", TLSCipher.AES_256_GCM_SHA384),
    ("TLS_CHACHA20_POLY1305_SHA256", TLSCipher.CHACHA20_POLY1305_SHA256),
]

class TLSGroup(int):
    """A TLS named group, as the two-octet code that appears on the wire."""

class Format(enum.IntEnum):
    """Which encoding a certificate or key blob is in.

    One DER blob holds exactly one object, while one PEM blob holds as many as
    were concatenated into it — which is how a chain, or a chain and its key,
    is usually shipped in a single file.
    """

    DER = 0
    PEM = 1

    SEQUENCE: ClassVar[int]
    """The octet a DER blob starts with: an ASN.1 ``SEQUENCE``."""

    @classmethod
    def of(cls, raw: Union[str, bytes]) -> "Format":
        """The format a blob is in, recognised from its contents.

        The first octet that is not whitespace decides it: DER starts with
        :data:`SEQUENCE`, and anything else is read as PEM.
        """
        raw = ffi.Library.encoded(raw)
        return cls(library.soyokaze_format_of(raw, len(raw)))

    @classmethod
    def certificates(cls, raw: Union[str, bytes]) -> List[bytes]:
        """Every certificate in one blob, as DER, in the order they appear.

        Sections that are not certificates are skipped, so a file holding a
        chain and its key parses to the chain alone.
        """
        raw = ffi.Library.encoded(raw)
        count = library.soyokaze_format_certificate_count(raw, len(raw))
        if count < 0:
            raise TLSError("the blob holds no certificate that will parse")
        return [library.soyokaze_format_certificate(raw, len(raw), index).take() for index in range(count)]

    @classmethod
    def certificate_list(cls, blobs: Iterable[Union[str, bytes]]) -> List[bytes]:
        """Every certificate across several blobs, in the order they were given."""
        return [certificate for blob in blobs for certificate in cls.certificates(blob)]

    @classmethod
    def private_key(cls, raw: Union[str, bytes]) -> bytes:
        """The private key in a blob, as DER."""
        raw = ffi.Library.encoded(raw)
        key = library.soyokaze_format_private_key(raw, len(raw)).taken()
        if key is None:
            raise TLSError("the blob holds no private key that will parse")
        return key

Format.SEQUENCE = library.soyokaze_format_sequence()

class Security:
    """What a connection turned out to be underneath.

    Stamped on every message a connection receives, so these read as absent on
    one the caller built. A QUIC connection reports TLS 1.3, which is what it
    carries, but not the cipher suite or group: the QUIC stack does not hand
    its session out.
    """

    def __init__(self, secure: bool = False, early_data: bool = False, tls: bool = False, tls_version: Optional[int] = None, tls_group: Optional[int] = None, tls_cipher: Optional[int] = None, quic: bool = False, quic_version: Optional[int] = None, peer_certificate: Optional[bytes] = None) -> None:
        self.secure: bool = secure
        self.early_data: bool = early_data
        self.tls: bool = tls
        self.tls_version: Optional[int] = tls_version
        self.tls_group: Optional[int] = tls_group
        self.tls_cipher: Optional[int] = tls_cipher
        self.quic: bool = quic
        self.quic_version: Optional[int] = quic_version
        self.peer_certificate: Optional[bytes] = peer_certificate
        """The certificate the peer presented, as DER, or ``None``: the
        server's on a client, and a client's on a server that asked for one
        (mutual TLS). ``soyokaze_security_t`` has no room for it, so
        :meth:`taken` and :meth:`build` leave it out."""

    @classmethod
    def taken(cls, struct: ffi.Security) -> "Security":
        """The :class:`Security` a ``soyokaze_security_t`` stands for."""
        return cls(
            struct.secure,
            struct.early_data,
            struct.tls,
            None if struct.tls_version < 0 else TLSVersion(struct.tls_version),
            None if struct.tls_group < 0 else TLSGroup(struct.tls_group),
            None if struct.tls_cipher < 0 else TLSCipher(struct.tls_cipher),
            struct.quic,
            None if struct.quic_version < 0 else struct.quic_version,
        )

    @classmethod
    def default(cls) -> "Security":
        """What a plain connection reports: nothing negotiated at all."""
        return cls.taken(library.soyokaze_security_default())

    @classmethod
    def quic_of(cls, quic_version: Optional[int] = None) -> "Security":
        """What a QUIC connection reports."""
        return cls.taken(library.soyokaze_security_quic(-1 if quic_version is None else quic_version))

    @classmethod
    def of(cls, message: Message) -> "Security":
        """What a message's connection turned out to be underneath."""
        security = cls.taken(library.soyokaze_message_security(message.handle))
        security.peer_certificate = message.peer_certificate
        return security

    def build(self) -> ffi.Security:
        """The ``soyokaze_security_t`` this stands for."""
        return ffi.Security(
            self.secure,
            self.early_data,
            self.tls,
            -1 if self.tls_version is None else int(self.tls_version),
            -1 if self.tls_group is None else int(self.tls_group),
            -1 if self.tls_cipher is None else int(self.tls_cipher),
            self.quic,
            -1 if self.quic_version is None else int(self.quic_version),
        )

    def apply(self, message: Message) -> None:
        """Stamps what the transport turned out to be onto a message."""
        struct = self.build()
        library.soyokaze_security_apply(ctypes.byref(struct), message.handle)

    def __repr__(self) -> str:
        return f"Security(secure={self.secure}, tls={self.tls}, quic={self.quic})"

class TLSConfig:
    """The TLS details a context is built with, beyond its identity and roots.

    Every field has a default that is safe on its own: TLS 1.2 and 1.3 only,
    forward-secret AEAD suites, post-quantum groups before the classical
    curves, ECDSA signatures before RSA-PSS and RSA-PKCS#1 (SHA-256 and up,
    never SHA-1), and the server's suite order. Each string is an
    OpenSSL list, entries separated by ``:`` and most preferred first;
    ``None`` takes soyokaze's safe list, never BoringSSL's wider default. In
    ``ciphers``, entries with an RFC 8446 name (``TLS_AES_256_GCM_SHA384``
    and so on) restrict and order TLS 1.3, and the rest TLS 1.2. The defaults
    serve and reach peers with ECDSA and RSA certificates alike.

    ``minimum_version`` is the oldest TLS version to negotiate, as a
    :class:`TLSVersion` (``TLSVersion.V1_2`` by default; ``TLSVersion.V1_3``
    refuses TLS 1.2 too). Nothing older than TLS 1.2 is accepted: building a
    context with it fails.
    """

    MINIMUM_VERSION: ClassVar[TLSVersion] = TLSVersion.V1_2
    """The oldest TLS version any context will ever negotiate, and the
    default for ``minimum_version``: RFC 8996 says TLS 1.0 and 1.1 MUST NOT be
    negotiated."""

    def __init__(self, ciphers: Optional[str] = None, groups: Optional[str] = None, signature_algorithms: Optional[str] = None, prefer_server_ciphers: bool = True, session_tickets: bool = True, early_data: bool = False, certificate_compression: bool = False, minimum_version: int = TLSVersion.V1_2) -> None:
        self.ciphers: Optional[str] = ciphers
        self.groups: Optional[str] = groups
        self.signature_algorithms: Optional[str] = signature_algorithms
        self.prefer_server_ciphers: bool = prefer_server_ciphers
        self.session_tickets: bool = session_tickets
        self.early_data: bool = early_data
        self.certificate_compression: bool = certificate_compression
        self.minimum_version: int = minimum_version

    def build(self) -> ffi.TLSConfig:
        """The ``soyokaze_tls_config_t`` this stands for.

        The struct keeps everything it points at alive on itself.
        """
        struct = library.soyokaze_tls_config_default()
        keepalive: List[ffi.Slice] = []

        for name in ("ciphers", "groups", "signature_algorithms"):
            value = getattr(self, name)
            if value is not None:
                view = ffi.Slice.of(ffi.Library.encoded(value))
                keepalive.append(view)
                setattr(struct, name, view)

        struct.prefer_server_ciphers = self.prefer_server_ciphers
        struct.session_tickets = self.session_tickets
        struct.early_data = self.early_data
        struct.certificate_compression = self.certificate_compression
        struct.minimum_version = int(self.minimum_version)

        struct.keepalive = keepalive
        return struct

class Identity:
    """A certificate chain and the private key that goes with it.

    Each chain entry and the key are DER or PEM, so the chain may arrive as
    one PEM bundle, as one certificate per entry, or as a mixture of the two.
    Nothing is parsed here; a malformed chain or key surfaces when a server
    is built from it.
    """

    def __init__(self, certificates: Sequence[Union[str, bytes]], key: Union[str, bytes]) -> None:
        blobs = [ffi.Library.encoded(certificate) for certificate in certificates]
        slices = [ffi.Slice.of(blob) for blob in blobs]
        array = (ffi.Slice * len(slices))(*slices)
        encoded = ffi.Library.encoded(key)
        handle: Optional[int] = library.soyokaze_identity_new(array, len(slices), encoded, len(encoded))
        if not handle:
            raise InvalidError("the chain or key was refused")
        self.handle: Optional[Union[int, ctypes.c_void_p]] = handle

    @classmethod
    def adopt(cls, handle: Union[int, ctypes.c_void_p]) -> "Identity":
        """A wrapper taking ownership of a ``soyokaze_identity_t`` handle."""
        identity = cls.__new__(cls)
        identity.handle = handle
        return identity

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_identity_free(self.handle)
            self.handle = None

    def chain(self) -> List[bytes]:
        """The certificate chain, as DER, in the order it was given."""
        count = library.soyokaze_identity_certificate_count(self.handle)
        if count < 0:
            raise TLSError("the chain holds no certificate that will parse")
        return [library.soyokaze_identity_certificate(self.handle, index).take() for index in range(count)]

    def private_key(self) -> bytes:
        """The private key, as DER."""
        key = library.soyokaze_identity_private_key(self.handle).taken()
        if key is None:
            raise TLSError("the identity holds no private key that will parse")
        return key

    def set_ocsp(self, ocsp: Optional[bytes]) -> None:
        """Staples ``ocsp``, a DER OCSP response for the leaf certificate, to
        every handshake that asks for one (RFC 6066 §8): the crate's
        ``Identity::with_ocsp``. ``None`` or empty staples nothing.

        The response is sent as it is given: fetching a fresh one before the
        last expires, and :meth:`Server.reload
        <soyokaze.api.server.Server.reload>` with it, is the caller's.
        """
        octets = ffi.Library.octets(ocsp) if ocsp else None
        if library.soyokaze_identity_set_ocsp(self.handle, octets, 0 if octets is None else len(octets)) != 0:
            raise InvalidError("the OCSP response was refused")

    @classmethod
    def from_pkcs12(cls, raw: Union[str, bytes], passphrase: Union[str, bytes]) -> "Identity":
        """An identity from a PKCS#12 archive, as ``.p12`` and ``.pfx`` files carry.

        ``passphrase`` has no default, as in the crate: an archive without one
        is opened with ``""``, said explicitly.
        """
        handle = ctypes.c_void_p()
        error = Error.out()
        encoded_raw = ffi.Library.encoded(raw)
        encoded_passphrase = ffi.Library.encoded(passphrase)
        Error.raise_for(library.soyokaze_identity_from_pkcs12(encoded_raw, len(encoded_raw), encoded_passphrase, len(encoded_passphrase), ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle)

class ECHKeys:
    """A server's ECH key pair, and the config that publishes its public half."""

    KEM_X25519_HKDF_SHA256: int = library.soyokaze_ech_kem_x25519_hkdf_sha256()
    """The one key encapsulation mechanism this library generates keys for."""

    KDF_HKDF_SHA256: int = library.soyokaze_ech_kdf_hkdf_sha256()
    """The one key derivation function this library offers."""

    AEAD_AES_128_GCM: int = library.soyokaze_ech_aead_aes_128_gcm()
    """The one AEAD this library offers."""

    MAXIMUM_NAME_LENGTH: int = library.soyokaze_ech_maximum_name_length()
    """How long a name a generated configuration says it can cover."""

    @classmethod
    def encode(cls, public_name: Union[str, bytes], config_id: int, public_key: bytes) -> bytes:
        """The ECHConfig a public name, config identifier and public key spell out."""
        public_name, public_key = ffi.Library.encoded(public_name), ffi.Library.encoded(public_key)
        return library.soyokaze_ech_keys_encode(public_name, len(public_name), config_id, public_key, len(public_key)).take()

    def __init__(self, config: bytes, private_key: bytes) -> None:
        """Keys rebuilt from a stored config and private key."""
        encoded_config, encoded_key = ffi.Library.encoded(config), ffi.Library.encoded(private_key)
        handle: Optional[int] = library.soyokaze_ech_keys_new(encoded_config, len(encoded_config), encoded_key, len(encoded_key))
        if not handle:
            raise InvalidError("the config or key was refused")
        self.handle: Optional[Union[int, ctypes.c_void_p]] = handle

    @classmethod
    def adopt(cls, handle: Union[int, ctypes.c_void_p]) -> "ECHKeys":
        """A wrapper taking ownership of a ``soyokaze_ech_keys_t`` handle."""
        keys = cls.__new__(cls)
        keys.handle = handle
        return keys

    def __del__(self) -> None:
        if getattr(self, "handle", None):
            library.soyokaze_ech_keys_free(self.handle)
            self.handle = None

    @classmethod
    def generate(cls, public_name: Union[str, bytes], config_id: int) -> "ECHKeys":
        """Generates a fresh X25519 key pair and the config that publishes it.

        ``public_name`` is what a watcher sees instead of the real server
        name, and must be a name the server can present a certificate for.
        ``config_id`` is the one-octet identifier the configuration is
        published under; it has no default, as in the crate, since a server
        rotating keys has to give each configuration its own.
        """
        handle = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(public_name)
        Error.raise_for(library.soyokaze_ech_keys_generate(encoded, len(encoded), config_id, ctypes.byref(handle), ctypes.byref(error)), error)
        return cls.adopt(handle)

    @property
    def config(self) -> Optional[bytes]:
        """The raw ECHConfig."""
        return library.soyokaze_ech_keys_config(self.handle).bytes()

    @property
    def private_key(self) -> Optional[bytes]:
        """The raw X25519 private key. Handle with care: this is the secret half."""
        return library.soyokaze_ech_keys_private_key(self.handle).bytes()

    def config_list(self) -> bytes:
        """The config wrapped as a one-entry ``ECHConfigList``, ready to publish.

        This is what goes in a client configuration's ECH mapping.
        """
        return library.soyokaze_ech_keys_config_list(self.handle).take()

class ECHConfig:
    """One ECH configuration, as far as a client needs to read it."""

    VERSION: int = library.soyokaze_ech_config_supported_version()
    """The version a configuration must carry to be understood."""

    def __init__(self, version: int, public_name: Optional[str], maximum_name_length: int) -> None:
        self.version: int = version
        self.public_name: Optional[str] = public_name
        self.maximum_name_length: int = maximum_name_length

    def __repr__(self) -> str:
        return f"ECHConfig({self.public_name!r})"

class ECHConfigList:
    """A list of ECH configurations, as published for a host."""

    def __init__(self, configs: List[ECHConfig]) -> None:
        self.configs: List[ECHConfig] = configs

    @classmethod
    def entry(cls, handle: ctypes.c_void_p, index: int) -> Tuple[int, Optional[str], int]:
        """The version, public name and padded name length of one entry."""
        version = library.soyokaze_ech_config_version(handle, index)
        public_name = library.soyokaze_ech_config_public_name(handle, index).text()
        maximum_name_length = library.soyokaze_ech_config_maximum_name_length(handle, index)
        return version, public_name, maximum_name_length

    @classmethod
    def parse(cls, raw: Union[str, bytes]) -> "ECHConfigList":
        """Parses a published ``ECHConfigList``.

        Configurations of other versions are skipped rather than rejected.
        """
        handle = ctypes.c_void_p()
        error = Error.out()
        encoded = ffi.Library.encoded(raw)
        Error.raise_for(library.soyokaze_ech_config_list_parse(encoded, len(encoded), ctypes.byref(handle), ctypes.byref(error)), error)

        count = library.soyokaze_ech_config_list_count(handle)
        configs = [ECHConfig(*cls.entry(handle, index)) for index in range(count)]

        library.soyokaze_ech_config_list_free(handle)
        return cls(configs)
