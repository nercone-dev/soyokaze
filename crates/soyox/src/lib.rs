//! soyox: an HTTP server, reverse proxy and gateway built on Soyokaze.
//!
//! The `soyox` command reads one TOML file ([`config`]), checks and
//! compiles it whole into a [`generation::Generation`], and serves it with
//! a [`runtime::Runtime`]: one Soyokaze server per listener, each with a
//! [`router::ListenerHandler`] that picks the virtual host ([`vhost`]) and
//! route ([`matching`]) for each request, runs it through the route's
//! [`options`], and acts: serving [`files`], proxying to an
//! [`upstream`] ([`proxy`]), redirecting, or answering a fixed response.
//! A reload builds a new generation and swaps it in whole.
//!
//! The user's reference is `docs/soyox.md`; the reasons behind the design
//! are in `.docs/soyox.md`.

pub mod units;
pub mod config;
pub mod errors;
pub mod template;
pub mod path;
pub mod matching;
pub mod vhost;
pub mod headers;
pub mod compression;
pub mod files;
pub mod access;
pub mod ratelimit;
pub mod auth;
pub mod cors;
pub mod log;
pub mod upstream;
pub mod proxy;
pub mod metrics;
pub mod options;
pub mod listener;
pub mod generation;
pub mod router;
pub mod runtime;
