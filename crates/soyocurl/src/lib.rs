//! soyocurl: a curl-compatible command line HTTP client on Soyokaze.
//!
//! It accepts every command line curl 8.24 accepts, read the way curl reads
//! it ([`parameters`], [`options`]), and does what curl does with it for
//! HTTP, HTTPS, WebSocket URLs fetched as HTTP, `file://`, and IPFS through
//! a gateway. What this build cannot do is refused the way a curl built
//! without the feature refuses it: exit status 4 (`CURLE_NOT_BUILT_IN`), or
//! 1 for another protocol.
//!
//! Each module is a part that stands alone: the option table, the command
//! line and config file reader, URL globbing, `-w`, `.netrc`, cookie files,
//! the HSTS and Alt-Svc caches, DNS over HTTPS, SigV4 signing, the dialer
//! and the transfer.

#![deny(clippy::undocumented_unsafe_blocks)]

pub mod address;
pub mod aws;
pub mod caches;
pub mod cookiefile;
pub mod dates;
pub mod dialer;
pub mod doh;
pub mod failure;
pub mod form;
pub mod glob;
pub mod help;
pub mod netrc;
pub mod numbers;
pub mod operation;
pub mod options;
pub mod output;
pub mod parameters;
pub mod protocols;
pub mod report;
pub mod runner;
pub mod tls;
pub mod trace;
pub mod transfer;
pub mod variables;
pub mod writeout;
pub mod xattr;
