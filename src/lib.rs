//! An HTTP/1, HTTP/2 and HTTP/3 library.
//!
//! Soyokaze speaks all three versions of HTTP through one set of types, and
//! the version a connection negotiated never has to be named by the code
//! using it.
//!
//! # Getting started
//!
//! Serve:
//!
//! ```no_run
//! use soyokaze::{PlainTextResponse, Port, Request, Response, Server};
//!
//! async fn hello(request: Request) -> Response {
//!     PlainTextResponse::new(format!("Hello from {}!", request.path()))
//! }
//!
//! # async fn example() -> Result<(), soyokaze::Error> {
//! let handle = Server::default().serve(hello, &[Port::TCP(8080)]).await?;
//! # handle.close(None).await;
//! # Ok(())
//! # }
//! ```
//!
//! Fetch:
//!
//! ```no_run
//! # async fn example() -> Result<(), soyokaze::Error> {
//! let client = soyokaze::Client::default();
//! let mut response = client.get("https://example.com/search").params(&[("q", "soyokaze")]).timeout(10.0).await?;
//!
//! let text = response.text().await?;
//! println!("{} {text}", response.status_code);
//! # Ok(())
//! # }
//! ```
//!
//! # The application layer
//!
//! What a program usually touches, with the same names and the same shape in
//! the Python bindings:
//!
//! - [`Request`] and [`Response`], with their [`Headers`] and [`Body`];
//! - the ready-made responses in [`responses`] — [`PlainTextResponse`],
//!   [`HTMLResponse`], [`MarkdownResponse`], [`JSONResponse`],
//!   [`TextResponse`], [`FileResponse`] and [`RedirectResponse`];
//! - [`Handler`], which answers requests and runs WebSockets, and [`Server`],
//!   which serves one; any `async fn(Request) -> Response` is a handler too;
//! - [`Client`], which sends a [`Request`] and returns the [`Response`] —
//!   [`Client::get`] and its siblings take fields, query parameters and
//!   timeouts on the way ([`RequestBuilder`]);
//! - [`WebSocketConnection`], read and written a whole
//!   [`WebSocketMessage`] at a time.
//!
//! # Layers
//!
//! Underneath, the crate is arranged in layers, each usable on its own, and
//! each module standing alone as a library for exactly its own concern:
//!
//! - [`helpers`] holds the codecs the versions share — [`codecs::huffman`],
//!   [`codecs::hpack`] for HTTP/2 and [`codecs::qpack`] for HTTP/3, over
//!   the shared vocabulary in [`codecs::fields`] — plus the small pieces
//!   ([`codecs::base64`], [`helpers::sha1`], [`codecs::percent`],
//!   [`helpers::text`], [`helpers::scan`], [`helpers::sync`]) everything else
//!   leans on. Nothing here knows about connections or transports.
//! - [`types`] is the vocabulary: [`Message`] — the type every connection
//!   sends and receives, of which [`Request`] and [`Response`] are the
//!   application's view — [`Headers`], [`Version`], [`Port`], [`Limits`].
//!   [`tls`] holds the TLS side of it — [`Security`] and the BoringSSL
//!   contexts — and [`cookies`], [`hsts`], [`responses`] and [`finalizer`]
//!   each hold one message-level concern.
//! - [`versions`] holds one connection type per version — [`versions::h1`],
//!   [`versions::h2`] and [`versions::h3`] — implementing the traits in
//!   [`versions::connection`] over the shared vocabulary in [`versions::common`].
//!   Each binary version keeps its wire format in a module of its own
//!   ([`versions::h2::frames`], [`versions::h3::frames`]), which encodes and
//!   decodes frames and knows nothing of connections, exactly as
//!   [`codecs::hpack`] and [`codecs::qpack`] do for field compression.
//!   [`versions::quic`] is the seam QUIC is consumed through, the transport
//!   counterpart of [`versions::connection::Transport`], and [`versions::negotiation`]
//!   bridges each transport into a connection the same way. A higher layer
//!   drives a lower one exactly the way an outside caller would.
//! - [`api`] holds the entry points: [`Client`] dials an origin, [`Server`]
//!   binds ports and accepts connections, [`api::gate`] admits them, and
//!   [`api::cluster`] runs the server across worker threads.
//!
//! # Symmetry
//!
//! Corresponding pieces are kept interchangeable on purpose. Client and server,
//! request and response, encoder and decoder, HTTP/1 and HTTP/2 and HTTP/3 —
//! each pair shares the shape of its counterpart, and version-specific
//! connections are drop-in replacements for one another wherever the protocol
//! itself does not force a difference. Prefer naming the base type
//! ([`versions::connection::Connection`], [`AnyConnection`]) over a concrete
//! version wherever a choice exists. Nothing keys on a version where the
//! transport is the real question: a port carries whichever versions run over
//! its transport, per [`Port::carries`], so a new version slots in without
//! touching the routing.
//!

// Every `unsafe` block says why it is sound; see `.docs/security/unsafe.md`.
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(not(unix))]
compile_error!("Soyokaze supports Linux and macOS only; Windows is not supported");

pub mod altsvc;
pub mod auth;
pub mod blocking;
pub mod body;
pub mod capsule;
pub mod connectudp;
pub mod cookies;
pub mod datagram;
pub mod errors;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod finalizer;
pub mod forwarded;
pub mod hsts;
pub mod multipart;
pub mod priority;
pub mod proxy;
pub mod proxyprotocol;
pub mod responses;
pub mod sse;
pub mod tls;
pub mod tunnel;
pub mod types;
pub mod websocket;

pub mod api {
    //! The entry points a user of the crate reaches for first.
    //!
    //! [`client`] dials an origin, keeping idle connections in a [`pool`],
    //! [`server`] binds ports and accepts connections, and [`common`] holds
    //! what the two configure in common.
    //! [`gate`] is the server's admission control, [`cluster`] runs it
    //! across worker threads, and [`observer`] is what it tells of the
    //! connections and exchanges it runs.

    pub mod client;
    pub mod cluster;
    pub mod common;
    pub mod gate;
    pub mod observer;
    pub mod pool;
    pub mod server;
}

pub mod versions {
    //! One connection type per HTTP version, over a shared vocabulary.
    //!
    //! [`common`] holds what every version shares, [`connection`] holds what a
    //! connection is before any version makes it concrete, [`quic`] is the
    //! seam QUIC is consumed through, [`negotiation`] turns an accepted
    //! transport into a connection, and [`h1`], [`h2`] and [`h3`] each
    //! implement one version.

    pub mod common;
    pub mod connection;
    pub mod h1;
    pub mod h2;
    #[cfg(feature = "http3")]
    pub mod h3;
    pub mod negotiation;
    #[cfg(feature = "http3")]
    pub mod quic;

    pub use connection::{AnyConnection, Connection, Stream, Transport};
    pub use h1::{H1Connection, H1Limits};
    pub use h2::{H2Connection, H2Limits};
    #[cfg(feature = "http3")]
    pub use h3::{H3Connection, H3Limits};
    pub use negotiation::{Incoming, Negotiation};
    #[cfg(feature = "http3")]
    pub use quic::{QUICDialer, QUICListener, QUICTransport};
}

pub mod codecs {
    //! Encoders and decoders, each a standalone library for one format.
    //!
    //! [`huffman`], [`hpack`] and [`qpack`] are the field compression formats,
    //! over the field vocabulary in [`fields`]; [`compression`] holds the
    //! content codings a body is carried in; [`base64`], [`percent`] and
    //! [`punycode`] are the text encodings URLs and the WebSocket handshake
    //! use; [`date`] reads and writes the HTTP date format; [`varint`] is
    //! the QUIC variable-length integer HTTP/3 frames and capsules count in;
    //! and [`structured`] reads and writes Structured Field Values (RFC
    //! 9651), the syntax `Priority` and `Capsule-Protocol` are written in.

    pub mod base64;
    pub mod compression;
    pub mod date;
    pub mod fields;
    pub mod hpack;
    pub mod huffman;
    pub mod percent;
    pub mod punycode;
    pub mod qpack;
    pub mod structured;
    pub mod table;
    pub mod varint;
}

pub mod helpers {
    //! Small general-purpose pieces the rest of the crate leans on.
    //!
    //! [`octets`] is the byte string field values are held in, [`text`] the
    //! string type built on it that field names are held in, [`scan`] searches and
    //! checks octets a word at a time, [`sync`] holds locking and deadline
    //! utilities, [`sha1`] is the digest the WebSocket handshake needs,
    //! [`md5`] and [`sha256`] are the digests HTTP Digest authentication
    //! needs, and [`random`] is the source of random octets.

    pub mod md5;
    pub mod octets;
    pub mod random;
    pub mod scan;
    pub mod sha1;
    pub mod sha256;
    pub mod sync;
    pub mod text;
}

pub use api::client::{Client, ClientConfig, ClientLimits, Redirect, RequestBuilder, RequestOptions, Resolver, RetryPolicy, SystemResolver};
pub use api::cluster::Cluster;
pub use api::common::VERSIONS;
pub use api::gate::{Gate, Permit};
pub use api::observer::{EventKind, Observation, ObservedConnection, Observer, ServerEvent};
pub use api::pool::PoolLimits;
pub use api::server::{AcceptBackoff, Handler, RawSocket, Server, ServerConfig, ServerHandle, ServerLimits, Shutdown};
pub use capsule::{Capsule, CapsuleProtocol};
pub use codecs::compression::Compression;
pub use connectudp::{UDPForwarder, UDPProxyPolicy, UDPProxyRequest, UDPProxySession, UDPTarget, UDPTemplate};
pub use cookies::{BundledSuffixes, Cookie, CookieJar, CookieLimits, PublicSuffixList, PublicSuffixes, SameSite, SetCookie, SingleLabel, StoredCookie};
pub use errors::Error;
pub use finalizer::{DateCache, RequestFinalizer, ResponseFinalizer};
pub use forwarded::{Forwarded, ForwardedClient, ForwardedElement, ForwardedNode, ForwardingFields, IPNetwork, TrustedProxies};
pub use helpers::octets::Octets;
pub use helpers::text::Text;
pub use hsts::{HSTSLimits, HSTSPolicy, HSTSStore};
pub use multipart::{Form, FormField, MultipartEvent, MultipartLimits, MultipartParser};
pub use priority::Priority;
pub use proxyprotocol::{ProxyHeader, ProxyProtocol};
pub use responses::{
    ByteRange, ByteRanges, ByteRangesBody, EntityTag, FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, PlainTextResponse, RedirectResponse, Status,
    TextResponse,
};
#[cfg(feature = "tls")]
pub use tls::PlatformRoots;
pub use tls::{
    ECHConfig, ECHConfigList, ECHKeys, ECHStatus, Format, Identity, IdentityStore, NamedIdentity, Security, TLSCipher, TLSConfig, TLSGroup, TLSVersion,
};
pub use types::{
    ALPN, Body, BodyReader, BodySender, BodyStream, ConnectionID, ExtensionMethod, HeaderCase, Headers, Interim, InterimReceiver, Limits, Message, Method,
    Piece, Port, Request, Response, Role, StreamID, TransportKind, URL, Version,
};
pub use versions::connection::{AnyConnection, Connection};
pub use websocket::{CloseCode, Connect, Frame, FrameHead, Handshake, Opcode, Upgrade, WebSocketConnection, WebSocketLimits, WebSocketMessage};
