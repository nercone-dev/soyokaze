//! The client and server for code that does not use `async`.
//!
//! [`Client`], [`RequestBuilder`], [`Response`], [`WebSocket`] and
//! [`Server`] mirror their asynchronous namesakes call for call, each call
//! blocking the calling thread until it is done. Underneath is a
//! [`Runtime`] of their own: a single-threaded Tokio runtime driven by a
//! thread it owns, so connections stay alive between calls — an HTTP/2
//! connection's driver, a pooled connection's keepalive — and the calling
//! thread only waits.
//!
//! A call made from a task of an asynchronous runtime is refused with
//! [`Error::Invalid`] rather than blocking it: a task that blocks its worker
//! thread stalls every other task on it, and on a single-threaded runtime
//! waits for itself forever. Code that is already `async` uses the
//! asynchronous API, or calls this one from `spawn_blocking`, which Tokio
//! lets wait.
//!
//! Tokio offers no way to ask whether a thread may block before trying, so
//! the refusal is Tokio's own panic, caught (see [`Runtime::block_on`]):
//! the panic hook still reports it on standard error first, and a program
//! built with `panic = "abort"` aborts there instead of getting the error.
//! Only a thread that has a runtime context at all pays this; any other
//! goes straight to waiting.
//!
//! The C and Python bindings are blocking already, and have no counterpart
//! to this module: each of their calls waits for its answer.

use std::sync::Arc;

use bytes::{Buf, Bytes};

use crate::errors::Error;
use crate::types::{Body, Port, Request};
use crate::websocket::WebSocketMessage;

/// A runtime of its own, for blocking on asynchronous work; see the module.
///
/// Dropping it stops the thread that drives it, and with it every
/// connection still open on it.
pub struct Runtime {
    handle: tokio::runtime::Handle,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Runtime {
    /// How long dropping a runtime waits for work on its blocking pool, a
    /// name lookup or a [`Server`] handler, that has not finished. What is
    /// still running then goes on by itself.
    ///
    /// Tokio waits without end by default, and a lookup cannot be cancelled:
    /// a resolver that does not answer would hold the thread dropping a
    /// client. Five seconds is the first timeout of the common stub
    /// resolvers (`resolv.conf(5)`).
    pub const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Starts a runtime and the thread that drives it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IO`] when the runtime or its thread cannot be
    /// started.
    pub fn new() -> Result<Self, Error> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().thread_name("soyokaze-blocking").build()?;
        let handle = runtime.handle().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::Builder::new().name("soyokaze-blocking".into()).spawn(move || {
            runtime.block_on(async {
                let _ = stopped.await;
            });
            runtime.shutdown_timeout(Self::SHUTDOWN_TIMEOUT);
        })?;

        Ok(Self { handle, stop: Some(stop), thread: Some(thread) })
    }

    /// Runs `future` to completion, blocking the calling thread meanwhile.
    ///
    /// A thread that is driving asynchronous work — a task on any Tokio
    /// runtime — cannot wait here: Tokio refuses with a panic before
    /// `future` is first polled, and that refusal is returned as
    /// [`Error::Invalid`] instead. A `spawn_blocking` closure is allowed,
    /// as Tokio allows it, since waiting is what its thread is for. A
    /// panic of `future`'s own goes on as the panic it is.
    ///
    /// Tokio documents that panic, and no way to ask beforehand: a
    /// `spawn_blocking` thread has a runtime context just as a task's has
    /// (`Handle::try_current` succeeds on both), and only the attempt tells
    /// them apart. So on a thread with a runtime context the refusal is
    /// caught: the panic hook still prints it to standard error, and with
    /// `panic = "abort"` the process aborts rather than returning the
    /// error. A thread with no runtime context, which Tokio cannot refuse,
    /// blocks without any of this, and any panic there goes on unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when called from a thread driving
    /// asynchronous work, and otherwise whatever `future` does.
    pub fn block_on<T>(&self, future: impl std::future::Future<Output = Result<T, Error>>) -> Result<T, Error> {
        if tokio::runtime::Handle::try_current().is_err() {
            return self.handle.block_on(future);
        }

        // AssertUnwindSafe: a panic of `future`'s is passed on unchanged,
        // and Tokio's refusal comes before anything has been touched.
        let mut future = std::pin::pin!(future);
        let caught = std::future::poll_fn(move |context| match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(context))) {
            Ok(std::task::Poll::Ready(output)) => std::task::Poll::Ready(Ok(output)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        });

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handle.block_on(caught))) {
            Ok(Ok(output)) => output,
            Ok(Err(payload)) => std::panic::resume_unwind(payload),
            Err(_) => Err(Error::Invalid(Self::INSIDE_RUNTIME.into())),
        }
    }

    /// What a call refused inside a runtime says.
    pub const INSIDE_RUNTIME: &'static str = "a blocking call was made on a thread that is driving asynchronous work, where it cannot wait; use the asynchronous API there, or make the call from spawn_blocking";

    /// The handle tasks are spawned through.
    pub fn handle(&self) -> &tokio::runtime::Handle {
        &self.handle
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Joined only from outside the runtime's own thread, which is where
        // a last handle could be dropped from inside a task.
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

/// [`crate::Client`], blocking.
pub struct Client {
    client: Arc<crate::Client>,
    runtime: Arc<Runtime>,
}

impl Client {
    /// A client configured by `config`, on a runtime of its own.
    ///
    /// # Errors
    ///
    /// As [`Runtime::new`].
    pub fn new(config: crate::ClientConfig) -> Result<Self, Error> {
        let runtime = Arc::new(Runtime::new()?);
        let client = {
            let _entered = runtime.handle().enter();
            Arc::new(crate::Client::new(config))
        };
        Ok(Self { client, runtime })
    }

    /// The asynchronous client underneath, for what this one does not offer.
    pub fn inner(&self) -> &crate::Client {
        &self.client
    }

    /// The runtime calls block on.
    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// A request, to be sent with [`RequestBuilder::send`].
    pub fn request(&self, request: Request) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: crate::RequestBuilder::new(&self.client, request) }
    }

    /// A request of any method; see [`crate::Client::fetch`].
    pub fn fetch(&self, method: crate::types::Method, url: &str) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.fetch(method, url) }
    }

    /// A `GET`; see [`crate::Client::get`].
    pub fn get(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.get(url) }
    }

    /// A `HEAD`; see [`crate::Client::head`].
    pub fn head(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.head(url) }
    }

    /// A `POST`; see [`crate::Client::post`].
    pub fn post(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.post(url, body) }
    }

    /// A `PUT`; see [`crate::Client::put`].
    pub fn put(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.put(url, body) }
    }

    /// A `PATCH`; see [`crate::Client::patch`].
    pub fn patch(&self, url: &str, body: impl Into<Body>) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.patch(url, body) }
    }

    /// A `DELETE`; see [`crate::Client::delete`].
    pub fn delete(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.delete(url) }
    }

    /// An `OPTIONS`; see [`crate::Client::options`].
    pub fn options(&self, url: &str) -> RequestBuilder<'_> {
        RequestBuilder { client: self, inner: self.client.options(url) }
    }

    /// Opens a WebSocket; see [`crate::Client::websocket`].
    ///
    /// # Errors
    ///
    /// As [`crate::Client::websocket`] and [`Runtime::block_on`].
    pub fn websocket(&self, url: &str) -> Result<WebSocket, Error> {
        let socket = self.runtime.block_on(self.client.websocket(url))?;
        Ok(WebSocket { socket, runtime: Arc::clone(&self.runtime) })
    }
}

impl Default for Client {
    /// A client with the default configuration.
    ///
    /// # Panics
    ///
    /// When the runtime cannot be started; [`Client::new`] reports that
    /// instead.
    fn default() -> Self {
        Self::new(crate::ClientConfig::default()).expect("a runtime starts")
    }
}

/// [`crate::RequestBuilder`], blocking.
#[must_use = "a request is sent only by send"]
pub struct RequestBuilder<'a> {
    client: &'a Client,
    inner: crate::RequestBuilder<'a>,
}

impl<'a> RequestBuilder<'a> {
    /// Adds a field; see [`crate::RequestBuilder::header`].
    pub fn header(self, name: impl Into<crate::helpers::text::Text>, value: impl Into<crate::helpers::octets::Octets>) -> Self {
        Self { inner: self.inner.header(name, value), ..self }
    }

    /// Adds query parameters; see [`crate::RequestBuilder::params`].
    pub fn params<N: AsRef<str>, V: AsRef<str>>(self, pairs: &[(N, V)]) -> Self {
        Self { inner: self.inner.params(pairs), ..self }
    }

    /// Sets the body; see [`crate::RequestBuilder::body`].
    pub fn body(self, body: impl Into<Body>) -> Self {
        Self { inner: self.inner.body(body), ..self }
    }

    /// Sets the timeout; see [`crate::RequestBuilder::timeout`].
    pub fn timeout(self, seconds: f64) -> Self {
        Self { inner: self.inner.timeout(seconds), ..self }
    }

    /// Sets the total timeout; see [`crate::RequestBuilder::total_timeout`].
    pub fn total_timeout(self, seconds: f64) -> Self {
        Self { inner: self.inner.total_timeout(seconds), ..self }
    }

    /// Asks for a priority; see [`crate::RequestBuilder::priority`].
    pub fn priority(self, priority: crate::priority::Priority) -> Self {
        Self { inner: self.inner.priority(priority), ..self }
    }

    /// The request as it stands.
    pub fn request(&self) -> &Request {
        self.inner.request()
    }

    /// Sends the request and waits for the response's field section; the
    /// body is read from the [`Response`].
    ///
    /// # Errors
    ///
    /// As [`crate::RequestBuilder::send`] and [`Runtime::block_on`].
    pub fn send(self) -> Result<Response, Error> {
        let response = self.client.runtime.block_on(self.inner.send())?;
        Ok(Response { response, runtime: Arc::clone(&self.client.runtime), held: Bytes::new() })
    }
}

/// [`crate::Response`], with its body read by blocking.
///
/// Its fields are the response's own, through `Deref`. The body is read
/// with [`Response::bytes`], [`Response::text`], [`Response::chunk`], or as
/// a [`std::io::Read`].
pub struct Response {
    response: crate::Response,
    runtime: Arc<Runtime>,
    /// What [`std::io::Read`] took from a piece and has not handed out yet.
    held: Bytes,
}

impl Response {
    /// The next piece of the body, or `None` at its end; see
    /// [`crate::Response::chunk`].
    ///
    /// # Errors
    ///
    /// As [`crate::Response::chunk`] and [`Runtime::block_on`].
    pub fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        if !self.held.is_empty() {
            return Ok(Some(std::mem::take(&mut self.held)));
        }
        self.runtime.block_on(self.response.chunk())
    }

    /// The rest of the body; see [`crate::Response::bytes`]. Takes the
    /// response, as reading it whole leaves nothing more to read.
    ///
    /// # Errors
    ///
    /// As [`crate::Response::bytes`] and [`Runtime::block_on`].
    pub fn bytes(mut self) -> Result<Bytes, Error> {
        let held = std::mem::take(&mut self.held);
        let rest = self.runtime.block_on(self.response.bytes())?;
        if held.is_empty() {
            return Ok(rest);
        }
        let mut whole = Vec::with_capacity(held.len() + rest.len());
        whole.extend_from_slice(&held);
        whole.extend_from_slice(&rest);
        Ok(Bytes::from(whole))
    }

    /// The rest of the body as text; see [`crate::Response::text`]. Takes
    /// the response, as [`Response::bytes`] does.
    ///
    /// # Errors
    ///
    /// As [`crate::Response::text`] and [`Runtime::block_on`].
    pub fn text(mut self) -> Result<String, Error> {
        if self.held.is_empty() {
            return self.runtime.block_on(self.response.text());
        }
        let bytes = self.bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::Invalid("the body is not UTF-8".into()))
    }

    /// The asynchronous response underneath.
    pub fn into_inner(self) -> crate::Response {
        self.response
    }
}

impl std::ops::Deref for Response {
    type Target = crate::Response;

    fn deref(&self) -> &crate::Response {
        &self.response
    }
}

impl std::ops::DerefMut for Response {
    fn deref_mut(&mut self) -> &mut crate::Response {
        &mut self.response
    }
}

impl std::io::Read for Response {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.held.is_empty() {
            match self.runtime.block_on(self.response.chunk()).map_err(std::io::Error::other)? {
                Some(piece) => self.held = piece,
                None => return Ok(0),
            }
        }

        let len = out.len().min(self.held.len());
        out[..len].copy_from_slice(&self.held[..len]);
        self.held.advance(len);
        Ok(len)
    }
}

/// [`crate::WebSocketConnection`], blocking.
pub struct WebSocket {
    socket: crate::WebSocketConnection,
    runtime: Arc<Runtime>,
}

impl WebSocket {
    /// The next whole message, or `None` once the peer has closed; see
    /// [`crate::WebSocketConnection::read`].
    ///
    /// # Errors
    ///
    /// As [`crate::WebSocketConnection::read`] and [`Runtime::block_on`].
    pub fn read(&mut self) -> Result<Option<WebSocketMessage>, Error> {
        self.runtime.block_on(self.socket.read())
    }

    /// Sends one whole message; see [`crate::WebSocketConnection::write`].
    ///
    /// # Errors
    ///
    /// As [`crate::WebSocketConnection::write`] and [`Runtime::block_on`].
    pub fn write(&mut self, message: impl Into<WebSocketMessage>) -> Result<(), Error> {
        self.runtime.block_on(self.socket.write(message))
    }

    /// Closes the socket; see [`crate::WebSocketConnection::close`].
    ///
    /// # Errors
    ///
    /// As [`Runtime::block_on`].
    pub fn close(mut self, code: crate::CloseCode, reason: &str) -> Result<(), Error> {
        let runtime = Arc::clone(&self.runtime);
        runtime.block_on(async {
            self.socket.close(code, reason).await;
            Ok(())
        })
    }

    /// The subprotocol the server selected, if any.
    pub fn subprotocol(&self) -> Option<&str> {
        self.socket.subprotocol()
    }
}

/// [`crate::Server`], serving a handler that blocks.
pub struct Server {
    server: crate::Server,
    runtime: Arc<Runtime>,
}

impl Server {
    /// A server configured by `config`, on a runtime of its own.
    ///
    /// # Errors
    ///
    /// As [`Runtime::new`].
    pub fn new(config: crate::ServerConfig) -> Result<Self, Error> {
        Ok(Self { server: crate::Server::new(config), runtime: Arc::new(Runtime::new()?) })
    }

    /// Binds `ports` and serves `handler` on them until the returned handle
    /// is closed.
    ///
    /// The handler is called on a thread of the runtime's blocking pool, one
    /// request at a time per thread, so it may block as it likes. It is
    /// given the request with its body already read in whole, within
    /// [`crate::Limits::max_message_body_size`]; a body that fails to
    /// arrive is answered without calling it: `413` past that ceiling, `408`
    /// when it takes too long, `400` otherwise. A handler that panics
    /// is answered `500`.
    ///
    /// # Errors
    ///
    /// As [`crate::Server::serve`] and [`Runtime::block_on`].
    pub fn serve<F>(&self, handler: F, ports: &[Port]) -> Result<ServerHandle, Error>
    where
        F: Fn(Request) -> crate::Response + Send + Sync + 'static,
    {
        let handler = Blocking(Arc::new(handler));
        let handle = self.runtime.block_on(self.server.serve(handler, ports))?;
        Ok(ServerHandle { handle: Some(handle), runtime: Arc::clone(&self.runtime) })
    }
}

impl Default for Server {
    /// A server with the default configuration.
    ///
    /// # Panics
    ///
    /// When the runtime cannot be started; [`Server::new`] reports that
    /// instead.
    fn default() -> Self {
        Self::new(crate::ServerConfig::default()).expect("a runtime starts")
    }
}

/// A function that blocks, as a [`crate::Handler`].
struct Blocking<F>(Arc<F>);

impl<F> crate::Handler for Blocking<F>
where
    F: Fn(Request) -> crate::Response + Send + Sync + 'static,
{
    async fn on_request(&self, request: Request) -> crate::Response {
        let mut request = request;
        let body = match request.body.take() {
            Some(body @ (Body::Data(_) | Body::Text(_))) => Some(body),
            Some(body) => {
                request.body = Some(body);
                match request.bytes().await {
                    Ok(bytes) => Some(Body::Data(bytes)),
                    // As the async server answers a body it could not take in.
                    Err(Error::Timeout(_)) => return crate::Response::new(408),
                    Err(error) => return crate::Response::new(crate::versions::h1::Refused::status(&error, 413).unwrap_or(400)),
                }
            }
            None => None,
        };
        request.body = body;

        let handler = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || handler(request)).await.unwrap_or_else(|_| crate::Response::new(500))
    }
}

/// [`crate::ServerHandle`], blocking.
pub struct ServerHandle {
    handle: Option<crate::ServerHandle>,
    runtime: Arc<Runtime>,
}

impl ServerHandle {
    /// The first bound address, if any port has one.
    pub fn address(&self) -> Option<std::net::SocketAddr> {
        self.handle.as_ref().and_then(crate::ServerHandle::address)
    }

    /// Every bound address.
    pub fn addresses(&self) -> &[std::net::SocketAddr] {
        self.handle.as_ref().map_or(&[], |handle| handle.addresses())
    }

    /// Stops serving; see [`crate::ServerHandle::close`].
    ///
    /// The wait covers every request still being handled, so one made from
    /// inside the server's own handler waits for the request that handler
    /// is answering — itself — until `timeout` (or
    /// [`crate::ServerConfig::shutdown_timeout`] for `None`) passes and the
    /// connection is aborted, its response unsent; with a timeout of zero,
    /// which waits as long as it takes, it never returns. A handler that
    /// wants to stop the server signals another thread to close it, and
    /// returns.
    ///
    /// # Errors
    ///
    /// As [`Runtime::block_on`].
    pub fn close(mut self, timeout: Option<f64>) -> Result<(), Error> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        self.runtime.block_on(async move {
            handle.close(timeout).await;
            Ok(())
        })
    }
}
