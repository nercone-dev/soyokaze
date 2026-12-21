//! A running soyox: its listeners, reloading, and shutting down.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use soyokaze::{Handler, Port, Request, Response, ServerConfig, ServerHandle};

use crate::errors::ConfigError;
use crate::generation::Generation;
use crate::metrics::Metrics;
use crate::router::{ListenerHandler, State};

/// Serves the metrics endpoint.
#[derive(Debug, Clone)]
pub struct MetricsHandler {
    /// The configuration in use.
    pub state: Arc<State>,
    /// The path metrics are served at.
    pub path: String,
}

impl Handler for MetricsHandler {
    async fn on_request(&self, request: Request) -> Response {
        if request.path() != self.path {
            return Response::new(404);
        }
        if !matches!(request.method, soyokaze::Method::GET | soyokaze::Method::HEAD) {
            return Response::new(405).with_header("allow", "GET, HEAD");
        }
        let generation = self.state.current();
        soyokaze::TextResponse::new("text/plain; version=0.0.4; charset=utf-8", self.state.metrics.render(&generation.upstreams))
    }
}

/// One listener being served.
pub struct Serving {
    /// Its name.
    pub name: String,
    /// The Soyokaze server, kept to replace certificates on reload.
    pub server: soyokaze::Server,
    /// Its handle.
    pub handle: ServerHandle,
}

/// A running soyox.
pub struct Runtime {
    /// The configuration in use.
    pub state: Arc<State>,
    /// The listeners, in configuration order.
    pub listeners: Vec<Serving>,
    /// The metrics listener, when there is one.
    pub metrics: Option<ServerHandle>,
    /// The file reloads read; `None` when started from text.
    pub path: Option<String>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Runtime").field("listeners", &self.listeners.iter().map(|serving| &serving.name).collect::<Vec<_>>()).field("path", &self.path).finish_non_exhaustive()
    }
}

impl Runtime {
    /// Loads the file at `path` and starts serving it.
    ///
    /// # Errors
    ///
    /// Returns the configuration error, or why a listener could not be
    /// bound.
    pub async fn start_file(path: &str) -> Result<Self, String> {
        let metrics = Arc::new(Metrics::default());
        let generation = Generation::load(path, &metrics).map_err(|error| error.to_string())?;
        Self::start(generation, metrics, Some(path.to_owned())).await
    }

    /// Starts serving `generation`, on the current runtime.
    ///
    /// # Errors
    ///
    /// Returns why a listener could not be bound; those bound before it are
    /// closed again.
    pub async fn start(generation: Generation, metrics: Arc<Metrics>, path: Option<String>) -> Result<Self, String> {
        let observe = generation.file.metrics.is_some();
        let metrics_section = generation.file.metrics.clone();
        let state = Arc::new(State::new(generation, metrics));
        let generation = state.current();
        generation.start();

        let mut listeners: Vec<Serving> = Vec::new();
        for (index, site) in generation.listeners.iter().enumerate() {
            let observer = observe.then(|| Arc::clone(&site.metrics) as Arc<dyn soyokaze::Observer>);
            let server = site.plan.server(observer);
            let handler = ListenerHandler { index, state: Arc::clone(&state) };
            match server.serve(handler, &site.plan.ports).await {
                Ok(handle) => listeners.push(Serving { name: site.plan.name.clone(), server, handle }),
                Err(error) => {
                    for serving in listeners {
                        serving.handle.close(Some(0.001)).await;
                    }
                    return Err(format!("listener {:?}: {error}", site.plan.name));
                }
            }
        }

        let metrics = match metrics_section {
            None => None,
            Some(section) => {
                let address: SocketAddr = section.address.parse().map_err(|_| "metrics.address is not ip:port".to_owned())?;
                let config = ServerConfig { address: address.ip(), server_header: false, ..ServerConfig::default() };
                let handler = MetricsHandler { state: Arc::clone(&state), path: section.path.clone() };
                match soyokaze::Server::new(config).serve(handler, &[Port::TCP(address.port())]).await {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        for serving in listeners {
                            serving.handle.close(Some(0.001)).await;
                        }
                        return Err(format!("metrics: {error}"));
                    }
                }
            }
        };

        generation.error_log.info(&format!("soyox started with {} listener(s)", listeners.len()));
        Ok(Self { state, listeners, metrics, path })
    }

    /// The addresses listener `name` is bound to.
    pub fn addresses(&self, name: &str) -> Vec<SocketAddr> {
        self.listeners.iter().find(|serving| serving.name == name).map(|serving| serving.handle.addresses().to_vec()).unwrap_or_default()
    }

    /// The metrics listener's address.
    pub fn metrics_address(&self) -> Option<SocketAddr> {
        self.metrics.as_ref().and_then(ServerHandle::address)
    }

    /// Reads the configuration file again and puts it in use; see
    /// [`Runtime::reload_text`].
    ///
    /// # Errors
    ///
    /// As [`Runtime::reload_text`]; the file must also be readable.
    pub fn reload(&self) -> Result<(), ConfigError> {
        let Some(path) = &self.path else {
            return Err(ConfigError::file("(none)", "soyox was not started from a file"));
        };
        match std::fs::read_to_string(path) {
            Ok(text) => self.reload_text(path, &text),
            Err(error) => {
                let error = ConfigError::file(path, error.to_string());
                self.refused(&error);
                Err(error)
            }
        }
    }

    /// Puts the configuration in `text` in use.
    ///
    /// The new configuration is loaded and checked whole first; if anything
    /// is wrong, nothing changes and the old one keeps serving. Listeners
    /// cannot be added, removed or rebound by a reload (their certificates
    /// can be replaced); a configuration that changes them is refused.
    /// Requests that arrive afterwards use the new configuration; requests
    /// already being answered finish under the old one.
    ///
    /// # Errors
    ///
    /// Returns why the new configuration was refused.
    pub fn reload_text(&self, file: &str, text: &str) -> Result<(), ConfigError> {
        let outcome = self.apply(file, text);
        if let Err(error) = &outcome {
            self.refused(error);
        }
        outcome
    }

    /// The work of [`Runtime::reload_text`].
    fn apply(&self, file: &str, text: &str) -> Result<(), ConfigError> {
        let current = self.state.current();
        let generation = Generation::parse(file, text, &self.state.metrics)?;
        if !current.same_listeners(&generation.file) {
            return Err(ConfigError::file(file, "the listeners, [global.limits], [global.connections], workers or [metrics] changed, which only a restart applies; the running configuration is kept"));
        }
        // Every listener's new certificates were already built once while
        // loading (in a scratch store), so replacing them is not expected
        // to fail; if one does all the same, those already replaced are put
        // back, so the listeners never serve a mix of the two files.
        let mut replaced: Vec<(&Serving, &crate::generation::ListenerSite)> = Vec::new();
        for ((serving, site), old) in self.listeners.iter().zip(&generation.listeners).zip(&current.listeners) {
            if !site.plan.secure {
                continue;
            }
            if let Err(error) = serving.server.reload(site.plan.config.identity.clone(), site.plan.config.server_names.clone()) {
                for (serving, old) in replaced {
                    let _ = serving.server.reload(old.plan.config.identity.clone(), old.plan.config.server_names.clone());
                }
                return Err(ConfigError::file(file, format!("listener {:?}: certificates: {error}", serving.name)));
            }
            replaced.push((serving, old));
        }
        generation.start();
        let replaced = self.state.replace(generation);
        self.state.metrics.reloads.fetch_add(1, Ordering::Relaxed);
        self.state.current().error_log.info("configuration reloaded");
        drop(replaced);
        Ok(())
    }

    /// Counts and logs a refused reload, in the log of the configuration
    /// still in use.
    fn refused(&self, error: &ConfigError) {
        self.state.metrics.reload_failures.fetch_add(1, Ordering::Relaxed);
        self.state.current().error_log.error(&format!("reload refused, keeping the running configuration: {error}"));
    }

    /// Stops accepting, lets connections finish for up to `timeout` seconds
    /// (the configured `shutdown_timeout` when `None`), then aborts the
    /// rest. Every listener drains at once.
    pub async fn shutdown(self, timeout: Option<f64>) {
        let timeout = timeout.unwrap_or(self.state.current().file.global.shutdown_timeout.0);
        let mut closing = tokio::task::JoinSet::new();
        for serving in self.listeners {
            closing.spawn(serving.handle.close(Some(timeout)));
        }
        if let Some(metrics) = self.metrics {
            closing.spawn(metrics.close(Some(timeout)));
        }
        while closing.join_next().await.is_some() {}
        let generation = self.state.current();
        generation.error_log.info("soyox stopped");
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(log) = &generation.access_log {
                log.close();
            }
            generation.error_log.close();
        })
        .await;
    }
}
