//! The client's features beyond a plain exchange, each against its
//! specification: mutual TLS, proxies, WebSocket options, TLS session
//! resumption, Alt-Svc, retries, authentication, resolvers, informational
//! responses, `Expect: 100-continue`, HTTP/2 connection sharing, Unix
//! sockets, redirect policies, server-sent events and the public suffix
//! list.
//!
//! Every server here listens on loopback, on a port the kernel chose, and is
//! stopped (or dropped with its runtime) before the test ends. Where the exact
//! octets matter the peer is scripted on a raw listener; elsewhere it is
//! soyokaze's own server.

#![allow(clippy::type_complexity)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use soyokaze::api::client::Resolver;
use soyokaze::{Body, Client, ClientConfig, Error, Handler, Method, PoolLimits, Port, Request, Response, Server, ServerConfig, URL, Version};

// ------------------------------------------------------------ shared helpers

/// Bounds every await a test makes on the network, so a hang fails.
async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future).await.expect("the test stalled")
}

/// A resolver that maps the listed names to loopback and counts what it is
/// asked; anything else does not resolve.
struct Pinned {
    names: Vec<String>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Pinned {
    fn new(names: &[&str]) -> (Arc<Self>, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        (Arc::new(Self { names: names.iter().map(|name| (*name).to_owned()).collect(), asked: asked.clone() }), asked)
    }
}

impl Resolver for Pinned {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<SocketAddr>, Error>> + Send + 'a>> {
        Box::pin(async move {
            self.asked.lock().expect("poisoned").push(host.to_owned());
            match self.names.iter().any(|name| name.eq_ignore_ascii_case(host)) {
                true => Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
                false => Err(Error::IO(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{host} is not pinned")))),
            }
        })
    }
}

/// One HTTP/1.1 request head as a scripted peer read it.
#[derive(Debug, Clone, Default)]
struct Head {
    connection: usize,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(field, _)| field.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

/// Reads one request head off `stream`, keeping what follows it in
/// `buffer`. `None` once the peer closes.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, buffer: &mut Vec<u8>) -> Option<Head> {
    let end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    };

    let text = String::from_utf8_lossy(&buffer[..end]).into_owned();
    buffer.drain(..end + 4);

    let mut lines = text.split("\r\n");
    let mut start = lines.next().unwrap_or("").split(' ');
    let (method, target) = (start.next().unwrap_or("").to_owned(), start.next().unwrap_or("").to_owned());
    let headers = lines.filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned())).collect();

    Some(Head { connection: 0, method, target, headers, body: Vec::new() })
}

/// Reads `length` octets of body into `head`, from `buffer` first.
async fn read_body<S: AsyncRead + Unpin>(stream: &mut S, buffer: &mut Vec<u8>, length: usize) -> Option<Vec<u8>> {
    while buffer.len() < length {
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
    Some(buffer.drain(..length).collect())
}

/// What a scripted origin answers a request with: the response octets, and
/// whether it then closes the connection.
type Script = Arc<dyn Fn(&Head, u16) -> (Vec<u8>, bool) + Send + Sync>;

/// A plaintext HTTP/1.1 origin that records every request and answers each
/// as its script says.
struct Origin {
    port: u16,
    accepted: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Head>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Origin {
    async fn start(script: Script) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (counter, log) = (accepted.clone(), seen.clone());

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connection = counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(Self::serve(stream, connection, port, script.clone(), log.clone()));
            }
        });

        Self { port, accepted, seen, task }
    }

    async fn serve(mut stream: TcpStream, connection: usize, port: u16, script: Script, log: Arc<Mutex<Vec<Head>>>) {
        let mut buffer = Vec::new();
        while let Some(mut head) = read_head(&mut stream, &mut buffer).await {
            let length = head.header("content-length").and_then(|value| value.parse().ok()).unwrap_or(0);
            let Some(body) = read_body(&mut stream, &mut buffer, length).await else {
                return;
            };
            head.connection = connection;
            head.body = body;
            log.lock().expect("poisoned").push(head.clone());

            let (answer, close) = script(&head, port);
            if stream.write_all(&answer).await.is_err() || close {
                return;
            }
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<Head> {
        self.seen.lock().expect("poisoned").clone()
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn ok(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn status(code: u16, fields: &str) -> Vec<u8> {
    format!("HTTP/1.1 {code} Status\r\n{fields}content-length: 0\r\n\r\n").into_bytes()
}

/// A plaintext HTTP/1.1 client.
fn plain(config: ClientConfig) -> Client {
    Client::new(ClientConfig { versions: vec![Version::V1_1], secure: false, ..config })
}

async fn fetch(client: &Client, request: Request) -> (u16, String) {
    let mut response = within(client.send(request)).await.expect("the request failed");
    let text = within(response.text()).await.expect("the body did not arrive");
    (response.status_code, text)
}

/// A handler made of a closure.
#[derive(Clone)]
struct Answer(Arc<dyn Fn(&Request) -> Response + Send + Sync>);

impl Answer {
    fn new(answer: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
        Self(Arc::new(answer))
    }
}

impl Handler for Answer {
    async fn on_request(&self, request: Request) -> Response {
        (self.0)(&request)
    }
}

/// Lowercase hexadecimal, as RFC 7616 writes digests.
fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

// ------------------------------------------------------------ 1. mutual TLS

#[cfg(feature = "tls")]
mod mutual_tls {
    //! RFC 8446 §4.3.2 and §4.4.2: a server may ask for a certificate, and a
    //! client presents one if it has one; a server that requires one aborts
    //! the handshake without it (`certificate_required`).

    use super::*;
    use soyokaze::tls::ClientAuth;
    use soyokaze::{Identity, ServerHandle};

    pub struct Issued {
        pub der: Vec<u8>,
        pub key: Vec<u8>,
    }

    pub fn issue(name: &str) -> Issued {
        let issued = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("no certificate");
        Issued { der: issued.cert.der().to_vec(), key: issued.signing_key.serialize_der() }
    }

    /// Answers with whether the handshake carried a client certificate, and
    /// keeps the last one seen.
    fn recorder(seen: Arc<Mutex<Vec<Option<Vec<u8>>>>>) -> Answer {
        Answer::new(move |request| {
            let certificate = request.security.peer_certificate.as_ref().map(|der| der.to_vec());
            let present = certificate.is_some();
            seen.lock().expect("poisoned").push(certificate);
            Response::new(200).with_body(if present { "present" } else { "absent" })
        })
    }

    async fn server(port: Port, versions: Vec<Version>, server_cert: &Issued, client_auth: ClientAuth, seen: Arc<Mutex<Vec<Option<Vec<u8>>>>>) -> ServerHandle {
        let server = Server::new(ServerConfig {
            versions,
            identity: Some(Identity::new(vec![server_cert.der.clone()], server_cert.key.clone())),
            client_auth: Some(client_auth),
            ..ServerConfig::default()
        });
        server.serve(recorder(seen), &[port]).await.expect("the port did not open")
    }

    fn client(versions: Vec<Version>, server_cert: &Issued, identity: Option<&Issued>) -> Client {
        let (resolver, _) = Pinned::new(&["localhost"]);
        Client::new(ClientConfig {
            versions,
            roots: Some(vec![server_cert.der.clone()]),
            identity: identity.map(|issued| Identity::new(vec![issued.der.clone()], issued.key.clone())),
            resolver,
            limits: soyokaze::ClientLimits { connection_timeout: 5.0, ..soyokaze::ClientLimits::default() },
            request_timeout: 5.0,
            ..ClientConfig::default()
        })
    }

    async fn required(port: Port, versions: Vec<Version>) {
        let server_cert = issue("localhost");
        let client_cert = issue("client.test");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = server(port, versions.clone(), &server_cert, ClientAuth { required: true, roots: vec![client_cert.der.clone()] }, seen.clone()).await;
        let url = format!("https://localhost:{}/", handle.address().expect("no address").port());

        let anonymous = client(versions.clone(), &server_cert, None);
        let refused = within(async { anonymous.send(Request::new(Method::GET, url.clone())).await?.text().await }).await;
        assert!(refused.is_err(), "a server requiring a certificate must not serve a client without one: {refused:?}");
        assert!(seen.lock().expect("poisoned").is_empty(), "no request may reach the handler without a certificate");

        let stranger = issue("stranger.test");
        let untrusted = client(versions.clone(), &server_cert, Some(&stranger));
        let refused = within(async { untrusted.send(Request::new(Method::GET, url.clone())).await?.text().await }).await;
        assert!(refused.is_err(), "a certificate that does not chain to the roots must be refused: {refused:?}");

        let known = client(versions, &server_cert, Some(&client_cert));
        let (code, text) = fetch(&known, Request::new(Method::GET, url)).await;
        assert_eq!((code, text.as_str()), (200, "present"));
        let last = seen.lock().expect("poisoned").last().cloned().flatten();
        assert_eq!(last.as_deref(), Some(client_cert.der.as_slice()), "the handler sees the client's leaf certificate, DER");

        handle.close(Some(1.0)).await;
    }

    async fn optional(port: Port, versions: Vec<Version>) {
        let server_cert = issue("localhost");
        let client_cert = issue("client.test");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = server(port, versions.clone(), &server_cert, ClientAuth { required: false, roots: vec![client_cert.der.clone()] }, seen.clone()).await;
        let url = format!("https://localhost:{}/", handle.address().expect("no address").port());

        let anonymous = client(versions.clone(), &server_cert, None);
        assert_eq!(fetch(&anonymous, Request::new(Method::GET, url.clone())).await, (200, "absent".to_owned()));
        assert_eq!(seen.lock().expect("poisoned").last().cloned(), Some(None), "no certificate is reported when none was presented");

        let known = client(versions, &server_cert, Some(&client_cert));
        assert_eq!(fetch(&known, Request::new(Method::GET, url)).await, (200, "present".to_owned()));
        assert_eq!(seen.lock().expect("poisoned").last().cloned().flatten().as_deref(), Some(client_cert.der.as_slice()));

        handle.close(Some(1.0)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_required_client_certificate_gates_tls() {
        required(Port::TCP(0), vec![Version::V2_0, Version::V1_1]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_optional_client_certificate_serves_both_over_tls() {
        optional(Port::TCP(0), vec![Version::V2_0, Version::V1_1]).await;
    }

    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_required_client_certificate_gates_quic() {
        required(Port::QUIC(0), vec![Version::V3_0]).await;
    }

    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_optional_client_certificate_serves_both_over_quic() {
        optional(Port::QUIC(0), vec![Version::V3_0]).await;
    }
}

// ------------------------------------------------------------ 2. proxies

mod proxies {
    //! RFC 9110 §9.3.6 (`CONNECT`), RFC 7617 (Basic for
    //! `Proxy-Authorization`), RFC 1928 (SOCKS5) and RFC 1929 (its
    //! username/password method).

    use super::*;
    use soyokaze::proxy::{NoProxy, Proxy, ProxyEnvironment};

    /// What a scripted proxy saw of one tunnel request.
    #[derive(Debug, Clone, Default)]
    pub struct Tunnel {
        /// The CONNECT head, for an HTTP proxy.
        pub head: Option<Head>,
        /// The SOCKS5 greeting's methods.
        pub methods: Vec<u8>,
        /// The RFC 1929 username and password.
        pub login: Option<(Vec<u8>, Vec<u8>)>,
        /// The SOCKS5 request's address type and address octets.
        pub address: Option<(u8, Vec<u8>)>,
        pub port: u16,
    }

    pub struct ScriptedProxy {
        pub port: u16,
        pub tunnels: Arc<Mutex<Vec<Tunnel>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for ScriptedProxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Relays a tunnel to loopback at `port`, whatever host was named: the
    /// proxy is where names resolve for a tunnel.
    async fn relay(mut client: TcpStream, port: u16, early: Vec<u8>) {
        let Ok(mut origin) = TcpStream::connect(("127.0.0.1", port)).await else {
            return;
        };
        if !early.is_empty() && origin.write_all(&early).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
    }

    impl ScriptedProxy {
        /// An HTTP proxy answering every CONNECT with `reply`, and relaying
        /// when it is a 2xx.
        pub async fn http(reply: &'static str) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
            let port = listener.local_addr().expect("no address").port();
            let tunnels = Arc::new(Mutex::new(Vec::new()));
            let log = tunnels.clone();

            let task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        let mut buffer = Vec::new();
                        let Some(head) = read_head(&mut stream, &mut buffer).await else {
                            return;
                        };
                        let target = head.target.rsplit_once(':').and_then(|(_, port)| port.parse::<u16>().ok()).unwrap_or(0);
                        log.lock().expect("poisoned").push(Tunnel { head: Some(head), port: target, ..Tunnel::default() });

                        if stream.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                        if reply.starts_with("HTTP/1.1 2") {
                            relay(stream, target, buffer).await;
                        }
                    });
                }
            });

            Self { port, tunnels, task }
        }

        /// A SOCKS5 proxy that asks for `login` when it is given and offered,
        /// and otherwise takes no authentication.
        pub async fn socks5(login: Option<(&'static str, &'static str)>) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
            let port = listener.local_addr().expect("no address").port();
            let tunnels = Arc::new(Mutex::new(Vec::new()));
            let log = tunnels.clone();

            let task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        let mut tunnel = Tunnel::default();

                        // RFC 1928 §3: VER NMETHODS METHODS.
                        let mut greeting = [0u8; 2];
                        if stream.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(greeting[1])];
                        if stream.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        tunnel.methods = methods.clone();

                        let choice = match login {
                            Some(_) if methods.contains(&2) => 2,
                            Some(_) => 0xFF,
                            None if methods.contains(&0) => 0,
                            None => 0xFF,
                        };
                        if stream.write_all(&[5, choice]).await.is_err() || choice == 0xFF {
                            log.lock().expect("poisoned").push(tunnel);
                            return;
                        }

                        if choice == 2 {
                            // RFC 1929 §2: VER ULEN UNAME PLEN PASSWD.
                            let mut version = [0u8; 2];
                            if stream.read_exact(&mut version).await.is_err() {
                                return;
                            }
                            let mut username = vec![0u8; usize::from(version[1])];
                            let mut plen = [0u8; 1];
                            if stream.read_exact(&mut username).await.is_err() || stream.read_exact(&mut plen).await.is_err() {
                                return;
                            }
                            let mut password = vec![0u8; usize::from(plen[0])];
                            if stream.read_exact(&mut password).await.is_err() {
                                return;
                            }
                            let accepted = login.is_some_and(|(user, pass)| version[0] == 1 && username == user.as_bytes() && password == pass.as_bytes());
                            tunnel.login = Some((username, password));
                            if stream.write_all(&[1, if accepted { 0 } else { 1 }]).await.is_err() || !accepted {
                                log.lock().expect("poisoned").push(tunnel);
                                return;
                            }
                        }

                        // RFC 1928 §4: VER CMD RSV ATYP DST.ADDR DST.PORT.
                        let mut request = [0u8; 4];
                        if stream.read_exact(&mut request).await.is_err() || request[..3] != [5, 1, 0] {
                            return;
                        }
                        let length = match request[3] {
                            1 => 4,
                            4 => 16,
                            3 => {
                                let mut length = [0u8; 1];
                                if stream.read_exact(&mut length).await.is_err() {
                                    return;
                                }
                                usize::from(length[0])
                            }
                            _ => return,
                        };
                        let mut address = vec![0u8; length];
                        let mut target = [0u8; 2];
                        if stream.read_exact(&mut address).await.is_err() || stream.read_exact(&mut target).await.is_err() {
                            return;
                        }
                        tunnel.address = Some((request[3], address));
                        tunnel.port = u16::from_be_bytes(target);
                        let port = tunnel.port;
                        log.lock().expect("poisoned").push(tunnel);

                        // RFC 1928 §6: succeeded, bound to 0.0.0.0:0.
                        if stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                            return;
                        }
                        relay(stream, port, Vec::new()).await;
                    });
                }
            });

            Self { port, tunnels, task }
        }

        pub fn tunnels(&self) -> Vec<Tunnel> {
            self.tunnels.lock().expect("poisoned").clone()
        }
    }

    fn through(proxy: &str, no_proxy: &str) -> Client {
        let (resolver, _) = Pinned::new(&["origin.test"]);
        plain(ClientConfig {
            proxy: Some(Proxy::parse(proxy).expect("not a proxy URL")),
            no_proxy: NoProxy::parse(no_proxy),
            resolver,
            pool: PoolLimits { per_origin: 0, ..PoolLimits::default() },
            ..ClientConfig::default()
        })
    }

    /// A name only the proxy can reach, so a request that arrives proves it
    /// went through the proxy. (The scripted proxies map every name to
    /// loopback.)
    fn hidden(origin: &Origin) -> String {
        format!("http://hidden.test:{}/via", origin.port)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connect_proxy_tunnels_to_the_origin_in_authority_form() {
        let origin = Origin::start(Arc::new(|_, _| (ok("tunnelled"), false))).await;
        let proxy = ScriptedProxy::http("HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let client = through(&format!("http://127.0.0.1:{}", proxy.port), "");

        assert_eq!(fetch(&client, Request::new(Method::GET, hidden(&origin))).await, (200, "tunnelled".to_owned()));

        let tunnels = proxy.tunnels();
        assert_eq!(tunnels.len(), 1);
        let head = tunnels[0].head.clone().expect("no CONNECT");
        // RFC 9110 §9.3.6: "CONNECT server.example.com:80 HTTP/1.1" with the
        // authority-form target, which RFC 9112 §3.2.3 makes host:port.
        assert_eq!(head.method, "CONNECT");
        assert_eq!(head.target, format!("hidden.test:{}", origin.port));
        // RFC 9112 §3.2: a client MUST send Host; for CONNECT it is the
        // target's authority.
        assert_eq!(head.header("host"), Some(format!("hidden.test:{}", origin.port).as_str()));
        assert!(head.header("proxy-authorization").is_none(), "no credentials, no Proxy-Authorization");

        let seen = origin.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].target, "/via", "inside the tunnel the request is origin-form");
        assert_eq!(seen[0].header("host"), Some(format!("hidden.test:{}", origin.port).as_str()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_credentials_go_as_basic_proxy_authorization() {
        let origin = Origin::start(Arc::new(|_, _| (ok("ok"), false))).await;
        let proxy = ScriptedProxy::http("HTTP/1.1 200 OK\r\n\r\n").await;
        let client = through(&format!("http://Aladdin:open%20sesame@127.0.0.1:{}", proxy.port), "");

        fetch(&client, Request::new(Method::GET, hidden(&origin))).await;

        let head = proxy.tunnels()[0].head.clone().expect("no CONNECT");
        // RFC 7617 §2's own example: Aladdin / open sesame.
        assert_eq!(head.header("proxy-authorization"), Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
        assert!(origin.seen()[0].header("proxy-authorization").is_none(), "Proxy-Authorization is for the proxy, never the origin");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_407_from_the_proxy_fails_the_request_and_nothing_reaches_the_origin() {
        let origin = Origin::start(Arc::new(|_, _| (ok("ok"), false))).await;
        let proxy =
            ScriptedProxy::http("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"p\"\r\ncontent-length: 0\r\n\r\n").await;
        let client = through(&format!("http://127.0.0.1:{}", proxy.port), "");

        let result = within(client.send(Request::new(Method::GET, hidden(&origin)))).await;
        assert!(result.is_err(), "a refused tunnel is a failure, not a response from the origin: {:?}", result.map(|response| response.status_code));
        assert_eq!(origin.accepted(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn socks5h_hands_the_proxy_the_name() {
        let origin = Origin::start(Arc::new(|_, _| (ok("socks"), false))).await;
        let proxy = ScriptedProxy::socks5(None).await;
        let client = through(&format!("socks5h://127.0.0.1:{}", proxy.port), "");

        assert_eq!(fetch(&client, Request::new(Method::GET, hidden(&origin))).await, (200, "socks".to_owned()));

        let tunnel = proxy.tunnels()[0].clone();
        // RFC 1928 §3: only the methods the client supports; none needed.
        assert_eq!(tunnel.methods, vec![0x00]);
        // RFC 1928 §5: ATYP 03, a length octet, then the name.
        assert_eq!(tunnel.address, Some((0x03, b"hidden.test".to_vec())));
        assert_eq!(tunnel.port, origin.port);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn socks5_resolves_locally_and_hands_the_proxy_an_address() {
        let origin = Origin::start(Arc::new(|_, _| (ok("socks"), false))).await;
        let proxy = ScriptedProxy::socks5(None).await;
        let client = through(&format!("socks5://127.0.0.1:{}", proxy.port), "");

        assert_eq!(fetch(&client, Request::new(Method::GET, format!("http://origin.test:{}/", origin.port))).await, (200, "socks".to_owned()));

        // ATYP 01: four octets of IPv4 address.
        assert_eq!(proxy.tunnels()[0].address, Some((0x01, vec![127, 0, 0, 1])));
        assert_eq!(origin.seen()[0].header("host"), Some(format!("origin.test:{}", origin.port).as_str()), "Host still names the origin, not the address");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn socks5_logs_in_with_rfc_1929_when_it_has_credentials() {
        let origin = Origin::start(Arc::new(|_, _| (ok("in"), false))).await;
        let proxy = ScriptedProxy::socks5(Some(("user", "pa:ss"))).await;
        let client = through(&format!("socks5h://user:pa:ss@127.0.0.1:{}", proxy.port), "");

        assert_eq!(fetch(&client, Request::new(Method::GET, hidden(&origin))).await, (200, "in".to_owned()));

        let tunnel = proxy.tunnels()[0].clone();
        assert!(tunnel.methods.contains(&0x02), "username/password must be offered: {:?}", tunnel.methods);
        assert_eq!(tunnel.login, Some((b"user".to_vec(), b"pa:ss".to_vec())));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_socks5_login_fails_the_request() {
        let origin = Origin::start(Arc::new(|_, _| (ok("in"), false))).await;
        let proxy = ScriptedProxy::socks5(Some(("user", "right"))).await;
        let client = through(&format!("socks5h://user:wrong@127.0.0.1:{}", proxy.port), "");

        assert!(within(client.send(Request::new(Method::GET, hidden(&origin)))).await.is_err());
        assert_eq!(origin.accepted(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_proxy_sends_a_listed_host_direct() {
        let origin = Origin::start(Arc::new(|_, _| (ok("direct"), false))).await;
        let proxy = ScriptedProxy::http("HTTP/1.1 200 OK\r\n\r\n").await;
        let client = through(&format!("http://127.0.0.1:{}", proxy.port), "localhost, 127.0.0.0/8");

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await, (200, "direct".to_owned()));
        assert!(proxy.tunnels().is_empty(), "an exempt host must not go through the proxy");
    }

    #[test]
    fn the_environment_is_not_read_unless_asked() {
        let config = ClientConfig::default();
        assert!(!config.proxy_from_environment, "a program goes through a proxy only when asked to");
        assert!(config.proxy.is_none());

        // Whatever the environment of this process holds, a default client
        // took nothing from it.
        let client = Client::new(ClientConfig::default());
        assert!(matches!(client.proxies, Ok(None)), "a default client must not take a proxy from the environment");
    }

    #[test]
    fn an_environment_lookup_picks_the_proxy_by_scheme() {
        let lookup = |name: &str| match name {
            "http_proxy" => Some("http://proxy.test:3128".to_owned()),
            "https_proxy" => Some("socks5h://socks.test".to_owned()),
            "no_proxy" => Some("internal.test".to_owned()),
            _ => None,
        };
        let environment = ProxyEnvironment::from_lookup(lookup).expect("the lookup did not read");

        assert_eq!(environment.select("http", "example.test", 80).map(|proxy| proxy.host.as_str()), Some("proxy.test"));
        let https = environment.select("https", "example.test", 443).expect("https goes through https_proxy");
        assert_eq!((https.host.as_str(), https.port), ("socks.test", 1080), "1080 is SOCKS's port (RFC 1928 §3)");
        assert!(environment.select("http", "api.internal.test", 80).is_none(), "no_proxy covers subdomains");
    }

    #[cfg(feature = "tls")]
    #[tokio::test(flavor = "multi_thread")]
    async fn https_through_a_connect_proxy_runs_tls_end_to_end() {
        let issued = super::mutual_tls::issue("localhost");
        let server = Server::new(ServerConfig {
            versions: vec![Version::V2_0, Version::V1_1],
            identity: Some(soyokaze::Identity::new(vec![issued.der.clone()], issued.key.clone())),
            ..ServerConfig::default()
        });
        let handle = server
            .serve(Answer::new(|request| Response::new(200).with_body(format!("secure={}", request.security.secure))), &[Port::TCP(0)])
            .await
            .expect("no port");
        let port = handle.address().expect("no address").port();

        let proxy = ScriptedProxy::http("HTTP/1.1 200 OK\r\n\r\n").await;
        let client = Client::new(ClientConfig {
            roots: Some(vec![issued.der.clone()]),
            proxy: Some(Proxy::parse(&format!("http://127.0.0.1:{}", proxy.port)).expect("not a URL")),
            ..ClientConfig::default()
        });

        // The certificate names localhost, and the client never resolves
        // it: the proxy does.
        assert_eq!(fetch(&client, Request::new(Method::GET, format!("https://localhost:{port}/"))).await, (200, "secure=true".to_owned()));
        assert_eq!(proxy.tunnels()[0].head.as_ref().map(|head| head.target.clone()), Some(format!("localhost:{port}")));

        handle.close(Some(1.0)).await;
    }
}

// ------------------------------------------------------------ 3. WebSocket

mod websocket_options {
    //! RFC 6455 §4.1 (the client's handshake) and §4.2.2 (the server's).

    use super::*;
    use soyokaze::Headers;
    use soyokaze::websocket::WebSocketOptions;

    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    /// A server that completes one upgrade per connection, choosing
    /// `select` as the subprotocol (when given) and setting a cookie.
    async fn upgrader(select: Option<&'static str>) -> (u16, Arc<Mutex<Vec<Head>>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let Some(head) = read_head(&mut stream, &mut buffer).await else {
                        return;
                    };
                    let key = head.header("sec-websocket-key").unwrap_or("").to_owned();
                    log.lock().expect("poisoned").push(head);

                    // RFC 6455 §4.2.2 item 5.4: base64(SHA-1(key + GUID)).
                    let accept = soyokaze::codecs::base64::Base64::encode(&soyokaze::helpers::sha1::SHA1::digest(format!("{key}{GUID}").as_bytes()));
                    let protocol = select.map(|name| format!("Sec-WebSocket-Protocol: {name}\r\n")).unwrap_or_default();
                    let answer = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{protocol}Set-Cookie: ws=learned; Path=/\r\n\r\n"
                    );
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        (port, seen, task)
    }

    fn client() -> Client {
        let (resolver, _) = Pinned::new(&["chat.test"]);
        plain(ClientConfig { resolver, ..ClientConfig::default() })
    }

    fn options(protocols: &[&str]) -> WebSocketOptions {
        let mut headers = Headers::new();
        headers.append("x-custom", "yes");
        headers.append("origin", "http://chat.test");
        WebSocketOptions { headers, protocols: protocols.iter().map(|name| (*name).to_owned()).collect() }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_handshake_carries_fields_protocols_and_cookies_and_learns_set_cookie() {
        let (port, seen, task) = upgrader(Some("v1.chat")).await;
        let client = client();
        let jar = client.jar.clone().expect("a default client keeps cookies");
        jar.learn(&URL::parse(&format!("http://chat.test:{port}/")).expect("no URL"), &["sid=abc; Path=/"], Instant::now());

        let socket =
            within(client.websocket_with(&format!("ws://chat.test:{port}/room"), &options(&["v2.chat", "v1.chat"]))).await.expect("the upgrade failed");

        assert_eq!(socket.subprotocol(), Some("v1.chat"), "the subprotocol the server selected is exposed");

        let head = seen.lock().expect("poisoned")[0].clone();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/room");
        assert_eq!(head.header("x-custom"), Some("yes"), "the caller's own fields are sent");
        assert_eq!(head.header("origin"), Some("http://chat.test"));
        assert_eq!(head.header("host"), Some(format!("chat.test:{port}").as_str()));
        // RFC 6455 §4.1 item 10: the offered subprotocols, in order of
        // preference, in one Sec-WebSocket-Protocol field.
        let offered: Vec<&str> = head.header("sec-websocket-protocol").expect("no subprotocols offered").split(',').map(str::trim).collect();
        assert_eq!(offered, vec!["v2.chat", "v1.chat"]);
        // RFC 6455 §4.1 item 11 lets a client send cookies (RFC 6265).
        assert!(head.header("cookie").is_some_and(|cookie| cookie.contains("sid=abc")), "the jar's cookies are sent: {:?}", head.header("cookie"));

        // RFC 6455 §4.1: a client may process Set-Cookie on the handshake.
        let learned = jar.cookie(&URL::parse(&format!("http://chat.test:{port}/")).expect("no URL"), Instant::now()).unwrap_or_default();
        assert!(learned.contains("ws=learned"), "Set-Cookie on the 101 must reach the jar: {learned:?}");

        drop(socket);
        task.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_protocol_header_is_sent_when_none_is_offered_and_none_selected() {
        let (port, seen, task) = upgrader(None).await;
        let socket = within(client().websocket_with(&format!("ws://chat.test:{port}/"), &options(&[]))).await.expect("the upgrade failed");

        assert_eq!(socket.subprotocol(), None);
        assert!(seen.lock().expect("poisoned")[0].header("sec-websocket-protocol").is_none());
        task.abort();
    }

    /// RFC 6455 §4.1, the client's checks on the response: a subprotocol
    /// "that was not present in the client's handshake" fails the
    /// connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_subprotocol_that_was_not_offered_fails_the_handshake() {
        let (port, _, task) = upgrader(Some("v3.chat")).await;
        let result = within(client().websocket_with(&format!("ws://chat.test:{port}/"), &options(&["v1.chat", "v2.chat"]))).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{:?}", result.map(|socket| socket.subprotocol().map(str::to_owned)));

        let (port, _, other) = upgrader(Some("v1.chat")).await;
        let result = within(client().websocket_with(&format!("ws://chat.test:{port}/"), &options(&[]))).await;
        assert!(result.is_err(), "a selection when none was offered fails too");

        task.abort();
        other.abort();
    }

    #[test]
    fn options_refuse_fields_the_handshake_sets_itself() {
        for name in ["Host", "Upgrade", "Connection", "Sec-WebSocket-Key", "sec-websocket-version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"] {
            let mut headers = Headers::new();
            headers.append(name, "x");
            let options = WebSocketOptions { headers, protocols: Vec::new() };
            assert!(matches!(options.check(), Err(Error::Invalid(_))), "{name} must be refused");
        }

        let mut headers = Headers::new();
        headers.append("authorization", "Bearer t");
        headers.append("origin", "https://example.test");
        assert!(WebSocketOptions { headers, protocols: vec!["chat".into()] }.check().is_ok());
    }

    /// RFC 6455 §4.1 item 10: each element "MUST be non-empty strings with
    /// characters in the range U+0021 to U+007E not including separator
    /// characters ... and MUST all be unique strings".
    #[test]
    fn options_refuse_protocols_that_are_not_unique_tokens() {
        for protocols in [vec![""], vec!["two words"], vec!["a,b"], vec!["semi;colon"], vec!["caf\u{e9}"], vec!["x", "x"], vec!["(paren)"]] {
            let options = WebSocketOptions { headers: Headers::new(), protocols: protocols.iter().map(|name| (*name).to_owned()).collect() };
            assert!(matches!(options.check(), Err(Error::Invalid(_))), "{protocols:?} must be refused");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bad_options_are_refused_before_anything_is_sent() {
        let (port, seen, task) = upgrader(None).await;
        let mut headers = Headers::new();
        headers.append("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");

        let result = within(client().websocket_with(&format!("ws://chat.test:{port}/"), &WebSocketOptions { headers, protocols: Vec::new() })).await;
        assert!(matches!(result, Err(Error::Invalid(_))));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(seen.lock().expect("poisoned").is_empty(), "nothing may be sent for options that do not check");
        task.abort();
    }
}

// ------------------------------------------------------------ 3b. switching protocols without extended CONNECT

#[cfg(feature = "tls")]
mod without_extended_connect {
    //! RFC 8441 §3: a client may not send `:protocol` until the server's
    //! SETTINGS_ENABLE_CONNECT_PROTOCOL is 1. Many servers that negotiate
    //! HTTP/2 never send it, and take a WebSocket by the HTTP/1.1 `Upgrade`
    //! (RFC 6455 §4) on the same port.

    use super::mutual_tls::{Issued, issue};
    use super::*;
    use soyokaze::tls::TLSStream;
    use soyokaze::versions::h2::Frame;
    use soyokaze::websocket::Upgrade;
    use soyokaze::{Identity, TLSConfig};

    /// Negotiates HTTP/2 or HTTP/1.1, and allows no extended CONNECT over the
    /// first; over the second it accepts whatever `Upgrade` it is asked for.
    /// Says which protocol each connection settled on.
    async fn server(issued: &Issued) -> (u16, Arc<Mutex<Vec<String>>>) {
        let identity = Identity::new(vec![issued.der.clone()], issued.key.clone());
        let acceptor = Arc::new(TLSConfig::default().server(&identity, &[Version::V2_0, Version::V1_1], None, None, None).expect("no acceptor"));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let settled = Arc::new(Mutex::new(Vec::new()));
        let log = settled.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    let mut stream = TLSStream::accept(&acceptor, stream).await.expect("no handshake");
                    let protocol = String::from_utf8_lossy(stream.ssl().selected_alpn_protocol().unwrap_or_default()).into_owned();
                    log.lock().expect("poisoned").push(protocol.clone());

                    let mut buffer = Vec::new();
                    if protocol == "h2" {
                        let mut settings = bytes::BytesMut::new();
                        Frame::Settings { ack: false, params: Vec::new() }.encode_into(&mut settings);
                        stream.write_all(&settings).await.expect("no SETTINGS");
                    } else {
                        let head = read_head(&mut stream, &mut buffer).await.expect("no request");
                        let accept = head.header("sec-websocket-key").map(|key| format!("sec-websocket-accept: {}\r\n", Upgrade::accept_key(key)));
                        let upgrade = head.header("upgrade").expect("no Upgrade");
                        let answer =
                            format!("HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: {upgrade}\r\n{}\r\n", accept.unwrap_or_default());
                        stream.write_all(answer.as_bytes()).await.expect("no answer");
                    }
                    let _ = stream.flush().await;
                    while stream.read_buf(&mut buffer).await.is_ok_and(|read| read > 0) {}
                });
            }
        });
        (port, settled)
    }

    fn client(issued: &Issued, versions: Vec<Version>) -> Client {
        let (resolver, _) = Pinned::new(&["localhost"]);
        Client::new(ClientConfig { versions, roots: Some(vec![issued.der.clone()]), resolver, ..ClientConfig::default() })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_websocket_falls_back_to_the_http_1_1_upgrade() {
        let issued = issue("localhost");
        let (port, settled) = server(&issued).await;
        let client = client(&issued, ClientConfig::default().versions);

        within(client.websocket(&format!("wss://localhost:{port}/"))).await.expect("the WebSocket did not open");
        assert_eq!(*settled.lock().expect("poisoned"), ["h2", "http/1.1"]);
    }

    /// RFC 9298 §3.2 opens the same tunnel by an HTTP/1.1 `Upgrade`, and §3.4
    /// by extended CONNECT.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_udp_proxy_falls_back_to_the_http_1_1_upgrade() {
        let issued = issue("localhost");
        let (port, settled) = server(&issued).await;
        let client = client(&issued, ClientConfig::default().versions);

        let template = format!("https://localhost:{port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
        within(client.udp_proxy(&template, "192.0.2.1", 53)).await.expect("the tunnel did not open");
        assert_eq!(*settled.lock().expect("poisoned"), ["h2", "http/1.1"]);
    }

    /// A client that leaves HTTP/1.1 out is not made to speak it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_that_offers_no_http_1_1_fails_instead() {
        let issued = issue("localhost");
        let (port, settled) = server(&issued).await;
        let client = client(&issued, vec![Version::V2_0]);

        let refused = within(client.websocket(&format!("wss://localhost:{port}/"))).await.map(|_| ());
        assert!(matches!(refused, Err(Error::Protocol(_))), "{refused:?}");
        assert_eq!(*settled.lock().expect("poisoned"), ["h2"]);
    }
}

// ------------------------------------------------------------ 4. TLS sessions

mod session_cache {
    //! RFC 8446 §C.4: "Clients SHOULD NOT reuse a ticket for multiple
    //! connections", so a cache hands each session out once.

    use soyokaze::tls::SessionCache;

    #[test]
    fn a_session_is_taken_once() {
        let cache = SessionCache::new(8);
        cache.put("https://a.test", 1);
        assert_eq!(cache.take("https://a.test"), Some(1));
        assert_eq!(cache.take("https://a.test"), None, "a ticket must not be handed out twice");
    }

    #[test]
    fn sessions_are_kept_per_origin_newest_first() {
        let cache = SessionCache::new(8);
        cache.put("https://a.test", 1);
        cache.put("https://b.test", 2);
        cache.put("https://a.test", 3);
        assert_eq!(cache.take("https://b.test"), Some(2));
        assert_eq!(cache.take("https://a.test"), Some(3));
        assert_eq!(cache.take("https://a.test"), Some(1));
        assert_eq!(cache.take("https://c.test"), None);
    }

    #[test]
    fn one_origin_keeps_no_more_than_per_origin() {
        let cache = SessionCache::new(64);
        for session in 0..10 {
            cache.put("https://a.test", session);
        }
        assert_eq!(cache.len(), SessionCache::<u32>::PER_ORIGIN);
        assert_eq!(cache.take("https://a.test"), Some(9), "the newest is kept");
    }

    #[test]
    fn the_oldest_is_evicted_past_the_capacity() {
        let cache = SessionCache::new(2);
        cache.put("https://a.test", 1);
        cache.put("https://b.test", 2);
        cache.put("https://c.test", 3);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.take("https://a.test"), None, "the oldest went first");
        assert_eq!(cache.take("https://c.test"), Some(3));
    }

    #[test]
    fn a_capacity_of_zero_keeps_nothing() {
        let cache = SessionCache::new(0);
        cache.put("https://a.test", 1);
        assert!(cache.is_empty());
        assert_eq!(cache.take("https://a.test"), None);
    }

    #[test]
    fn forget_and_clear_drop_sessions() {
        let cache = SessionCache::new(8);
        cache.put("https://a.test", 1);
        cache.put("https://b.test", 2);
        cache.forget("https://a.test");
        assert_eq!(cache.take("https://a.test"), None);
        cache.clear();
        assert!(cache.is_empty());
    }
}

#[cfg(feature = "tls")]
mod resumption {
    //! RFC 8446 §2.2: a client resumes with a ticket from an earlier
    //! connection, which a server observes as a reused session.

    use super::*;
    use soyokaze::Identity;

    /// A TLS server answering one HTTP/1.1 request per connection, recording
    /// whether each handshake resumed a session.
    async fn server() -> (u16, Arc<Mutex<Vec<bool>>>, Vec<u8>, tokio::task::JoinHandle<()>) {
        server_with(super::mutual_tls::issue("localhost")).await
    }

    /// [`server`], presenting `issued`.
    async fn server_with(issued: super::mutual_tls::Issued) -> (u16, Arc<Mutex<Vec<bool>>>, Vec<u8>, tokio::task::JoinHandle<()>) {
        let identity = Identity::new(vec![issued.der.clone()], issued.key.clone());
        let keys = soyokaze::tls::TicketKeys::new(0.0);
        let acceptor = soyokaze::TLSConfig::default().server(&identity, &[Version::V1_1], None, Some(&keys), None).expect("no context");

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let reused = Arc::new(Mutex::new(Vec::new()));
        let log = reused.clone();
        let acceptor = Arc::new(acceptor);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = tokio_boring::accept(&acceptor, stream).await else {
                        return;
                    };
                    log.lock().expect("poisoned").push(stream.ssl().session_reused());
                    let mut buffer = Vec::new();
                    if read_head(&mut stream, &mut buffer).await.is_some() {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok").await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        (port, reused, issued.der, task)
    }

    async fn handshakes(max_tls_sessions: usize, session_tickets: bool) -> Vec<bool> {
        let (port, reused, root, task) = server().await;
        let (resolver, _) = Pinned::new(&["localhost"]);
        let client = Client::new(ClientConfig {
            versions: vec![Version::V1_1],
            roots: Some(vec![root]),
            resolver,
            max_tls_sessions,
            tls: soyokaze::TLSConfig { session_tickets, ..soyokaze::TLSConfig::default() },
            pool: PoolLimits { per_origin: 0, ..PoolLimits::default() },
            ..ClientConfig::default()
        });

        for _ in 0..3 {
            assert_eq!(fetch(&client, Request::new(Method::GET, format!("https://localhost:{port}/"))).await, (200, "ok".to_owned()));
        }
        task.abort();
        reused.lock().expect("poisoned").clone()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_connection_to_an_origin_resumes() {
        let reused = handshakes(ClientConfig::MAX_TLS_SESSIONS, true).await;
        assert_eq!(reused, vec![false, true, true], "every connection after the first must resume");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_limit_of_zero_turns_resumption_off() {
        assert_eq!(handshakes(0, true).await, vec![false, false, false]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tickets_off_turns_resumption_off() {
        assert_eq!(handshakes(ClientConfig::MAX_TLS_SESSIONS, false).await, vec![false, false, false]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_is_not_offered_to_another_origin() {
        // One certificate for both, so only the origin tells them apart.
        let issued = super::mutual_tls::issue("localhost");
        let copy = super::mutual_tls::Issued { der: issued.der.clone(), key: issued.key.clone() };
        let (first, reused_first, root, task_first) = server_with(issued).await;
        let (second, reused_second, _, task_second) = server_with(copy).await;
        let (resolver, _) = Pinned::new(&["localhost"]);
        let client = Client::new(ClientConfig {
            versions: vec![Version::V1_1],
            roots: Some(vec![root]),
            resolver,
            pool: PoolLimits { per_origin: 0, ..PoolLimits::default() },
            ..ClientConfig::default()
        });

        fetch(&client, Request::new(Method::GET, format!("https://localhost:{first}/"))).await;
        fetch(&client, Request::new(Method::GET, format!("https://localhost:{second}/"))).await;

        assert_eq!(reused_first.lock().expect("poisoned").clone(), vec![false]);
        assert_eq!(reused_second.lock().expect("poisoned").clone(), vec![false], "a session is filed under the origin it came from");
        task_first.abort();
        task_second.abort();
    }
}

// ------------------------------------------------------------ 5. Alt-Svc

mod alt_svc {
    //! RFC 7838: an origin advertises an alternative service, which a client
    //! may use for later requests; `clear` withdraws every one.

    use super::*;

    /// Anyone on the path can write a cleartext response, so one must not be
    /// able to point later secure requests elsewhere (RFC 7838 §2.1 asks for
    /// "reasonable assurances" that an alternative is valid for the origin;
    /// the crate learns alternatives from secure responses only).
    #[tokio::test(flavor = "multi_thread")]
    async fn an_insecure_response_teaches_nothing() {
        let origin = Origin::start(Arc::new(|_, _| (b"HTTP/1.1 200 OK\r\nalt-svc: h3=\":443\"; ma=60\r\ncontent-length: 0\r\n\r\n".to_vec(), false))).await;
        let client = Client::new(ClientConfig { secure: false, ..ClientConfig::default() });

        fetch(&client, Request::new(Method::GET, origin.url("/"))).await;

        if let Some(cache) = &client.alternatives {
            assert!(cache.is_empty(), "an alternative learned over cleartext could steer the next secure request");
        }
    }

    #[cfg(feature = "http3")]
    mod over_quic {
        use super::super::*;
        use soyokaze::{Identity, ServerHandle};
        use std::sync::atomic::AtomicU16;

        struct Both {
            handle: ServerHandle,
            tcp: u16,
            quic: u16,
            versions: Arc<Mutex<Vec<Version>>>,
            /// The `Alt-Used` of each request, in the order they arrived.
            alt_used: Arc<Mutex<Vec<Option<String>>>>,
            root: Vec<u8>,
        }

        /// A server on a TCP port (TLS: HTTP/2 and HTTP/1.1) and a QUIC port
        /// (HTTP/3), answering with `advertise(quic port)` as Alt-Svc.
        async fn both(advertise: fn(u16, &Request) -> Option<String>) -> Both {
            let issued = super::super::mutual_tls::issue("localhost");
            let quic = Arc::new(AtomicU16::new(0));
            let versions = Arc::new(Mutex::new(Vec::new()));
            let alt_used = Arc::new(Mutex::new(Vec::new()));
            let (port, log, used) = (quic.clone(), versions.clone(), alt_used.clone());

            let handler = Answer::new(move |request| {
                log.lock().expect("poisoned").push(request.version);
                used.lock().expect("poisoned").push(request.headers.get("alt-used").map(str::to_owned));
                let mut response = Response::new(200).with_body(format!("{}", request.version));
                if let Some(value) = advertise(port.load(Ordering::SeqCst), request) {
                    response = response.with_header("alt-svc", value);
                }
                response
            });

            let server = Server::new(ServerConfig {
                versions: vec![Version::V3_0, Version::V2_0, Version::V1_1],
                identity: Some(Identity::new(vec![issued.der.clone()], issued.key.clone())),
                ..ServerConfig::default()
            });
            let handle = server.serve(handler, &[Port::TCP(0), Port::QUIC(0)]).await.expect("the ports did not open");
            let addresses = handle.addresses().to_vec();
            assert_eq!(addresses.len(), 2);
            let (tcp, udp) = (addresses[0].port(), addresses[1].port());
            quic.store(udp, Ordering::SeqCst);

            Both { handle, tcp, quic: udp, versions, alt_used, root: issued.der }
        }

        // Allow the whole request budget for a working alternative. Under
        // emulation even loopback QUIC can take longer than the default
        // 250 ms before TCP joins the race. Fallback tests keep that race.
        const WAIT_FOR_QUIC: f64 = 10.0;

        fn client(root: &[u8], connection_attempt_delay: f64) -> Client {
            let (resolver, _) = Pinned::new(&["localhost"]);
            Client::new(ClientConfig {
                roots: Some(vec![root.to_vec()]),
                resolver,
                // Every request dials, so each is a fresh choice between the
                // origin and its alternative.
                pool: PoolLimits { per_origin: 0, ..PoolLimits::default() },
                connection_attempt_delay,
                request_timeout: 10.0,
                ..ClientConfig::default()
            })
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_learned_h3_alternative_carries_the_next_request() {
            let server = both(|quic, _| Some(format!("h3=\":{quic}\"; ma=60"))).await;
            let client = client(&server.root, WAIT_FOR_QUIC);
            let url = format!("https://localhost:{}/", server.tcp);

            fetch(&client, Request::new(Method::GET, url.clone())).await;
            let parsed = URL::parse(&url).expect("no URL");
            let learned = client.alternative(&parsed).expect("the alternative was not learned");
            assert_eq!((learned.protocol.as_str(), learned.port), ("h3", server.quic));

            let mut response = within(client.send(Request::new(Method::GET, url))).await.expect("the second request failed");
            assert_eq!(response.version, Version::V3_0, "the next request must go over the advertised HTTP/3 alternative");
            within(response.text()).await.expect("no body");

            let versions = server.versions.lock().expect("poisoned").clone();
            assert_eq!(versions.last(), Some(&Version::V3_0));
            server.handle.close(Some(1.0)).await;
        }

        /// RFC 7838 §5: a client SHOULD send `Alt-Used` (`uri-host [ ":"
        /// port ]`) in every request over an alternative service, and only
        /// there: the request to the origin itself carries none.
        #[tokio::test(flavor = "multi_thread")]
        async fn requests_over_the_alternative_name_it_in_alt_used() {
            let server = both(|quic, _| Some(format!("h3=\":{quic}\"; ma=60"))).await;
            let client = client(&server.root, WAIT_FOR_QUIC);
            let url = format!("https://localhost:{}/", server.tcp);

            fetch(&client, Request::new(Method::GET, url.clone())).await;
            for _ in 0..2 {
                let mut response = within(client.send(Request::new(Method::GET, url.clone()))).await.expect("the request failed");
                assert_eq!(response.version, Version::V3_0);
                within(response.text()).await.expect("no body");
            }

            let used = server.alt_used.lock().expect("poisoned").clone();
            let named = format!("localhost:{}", server.quic);
            assert_eq!(
                used,
                vec![None, Some(named.clone()), Some(named)],
                "Alt-Used must name the alternative on each request over it, and be absent on the origin"
            );
            server.handle.close(Some(1.0)).await;
        }

        /// RFC 7838 §3: `Alt-Svc: clear` "indicates that the origin
        /// requests all alternatives for that origin to be invalidated".
        #[tokio::test(flavor = "multi_thread")]
        async fn clear_withdraws_the_alternative() {
            let server = both(|quic, request| match request.version {
                Version::V3_0 => Some("clear".to_owned()),
                _ => Some(format!("h3=\":{quic}\"; ma=60")),
            })
            .await;
            let client = client(&server.root, WAIT_FOR_QUIC);
            let url = format!("https://localhost:{}/", server.tcp);
            let parsed = URL::parse(&url).expect("no URL");

            fetch(&client, Request::new(Method::GET, url.clone())).await;
            assert!(client.alternative(&parsed).is_some());

            let mut response = within(client.send(Request::new(Method::GET, url.clone()))).await.expect("the request failed");
            assert_eq!(response.version, Version::V3_0);
            within(response.text()).await.expect("no body");

            assert!(client.alternative(&parsed).is_none(), "clear must remove every alternative of the origin");
            let mut response = within(client.send(Request::new(Method::GET, url))).await.expect("the request failed");
            assert_ne!(response.version, Version::V3_0, "with nothing advertised the origin itself is used");
            within(response.text()).await.expect("no body");
            server.handle.close(Some(1.0)).await;
        }

        /// RFC 7838 §2.4: a client may fall back to the origin when the
        /// alternative cannot be reached.
        #[tokio::test(flavor = "multi_thread")]
        async fn an_unreachable_alternative_falls_back_to_tcp() {
            fallback(false).await;
        }

        /// The crate's own promise (`ClientConfig::alt_svc`): "An
        /// alternative that fails is forgotten". A QUIC attempt to a dead UDP
        /// port is never answered, so it loses the race to TCP rather than
        /// failing, and is tried again on every connection until its `ma`
        /// runs out, each time costing the attempt delay.
        #[tokio::test(flavor = "multi_thread")]
        async fn an_unreachable_alternative_is_forgotten() {
            fallback(true).await;
        }

        async fn fallback(forgotten: bool) {
            // A UDP port nobody listens on: bound, its number taken, dropped.
            let dead = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("no socket").local_addr().expect("no address").port();
            let server = both(|_, request| match request.version {
                Version::V3_0 => None,
                _ => None,
            })
            .await;
            let client = client(&server.root, ClientConfig::CONNECTION_ATTEMPT_DELAY);
            let url = format!("https://localhost:{}/", server.tcp);
            let parsed = URL::parse(&url).expect("no URL");

            let field = soyokaze::altsvc::AltSvc::parse(&format!("h3=\":{dead}\"; ma=60")).expect("not an Alt-Svc value");
            client.alternatives.as_ref().expect("Alt-Svc is on by default").learn(&parsed.origin(), &field, Instant::now());
            assert!(client.alternative(&parsed).is_some());

            let started = Instant::now();
            let mut response = within(client.send(Request::new(Method::GET, url))).await.expect("the request must fall back to the origin");
            within(response.text()).await.expect("no body");
            assert_ne!(response.version, Version::V3_0);
            assert!(started.elapsed() < Duration::from_secs(8), "the fallback took {:?}", started.elapsed());
            if forgotten {
                assert!(client.alternative(&parsed).is_none(), "an alternative that failed is forgotten");
            }
            server.handle.close(Some(1.0)).await;
        }
    }
}

// ------------------------------------------------------------ 6. retries

mod retries {
    //! RFC 9110 §9.2.2 (idempotent methods) and §10.2.3 (`Retry-After`).

    use super::*;
    use soyokaze::BodyStream;
    use soyokaze::api::client::RetryPolicy;
    use soyokaze::codecs::date::HTTPDate;

    fn retrying(policy: RetryPolicy) -> Client {
        plain(ClientConfig { retry: policy, ..ClientConfig::default() })
    }

    fn quick() -> RetryPolicy {
        RetryPolicy { max_retries: 2, backoff: 0.01, max_backoff: 0.05, ..RetryPolicy::default() }
    }

    /// Answers the first `failures` requests with `failure`, the rest with 200.
    async fn flaky(failures: usize, failure: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Origin {
        let count = Arc::new(AtomicUsize::new(0));
        Origin::start(Arc::new(move |_, _| match count.fetch_add(1, Ordering::SeqCst) < failures {
            true => (failure(), false),
            false => (ok("done"), false),
        }))
        .await
    }

    #[test]
    fn the_default_policy_never_retries() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_retries, 0);
        assert!(policy.idempotent_only);
        assert_eq!(ClientConfig::default().retry, policy);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_client_returns_a_503_as_it_came() {
        let origin = flaky(1, || status(503, "")).await;
        let (code, _) = fetch(&plain(ClientConfig::default()), Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(code, 503);
        assert_eq!(origin.seen().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_idempotent_request_is_retried_on_503_and_429() {
        for code in [503, 429] {
            let origin = flaky(2, move || status(code, "")).await;
            assert_eq!(fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await, (200, "done".to_owned()));
            assert_eq!(origin.seen().len(), 3, "two retries after {code}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn retries_stop_at_max_retries() {
        let origin = flaky(10, || status(503, "")).await;
        let (code, _) = fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(code, 503, "the last answer is returned once retries run out");
        assert_eq!(origin.seen().len(), 3, "one request and max_retries retries");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_status_outside_the_list_is_not_retried() {
        let origin = flaky(1, || status(500, "")).await;
        let (code, _) = fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(code, 500);
        assert_eq!(origin.seen().len(), 1);
    }

    /// RFC 9110 §10.2.3: `Retry-After: 1` is one second of delay.
    #[tokio::test(flavor = "multi_thread")]
    async fn retry_after_in_seconds_is_waited_for() {
        let origin = flaky(1, || status(503, "retry-after: 1\r\n")).await;
        let started = Instant::now();
        assert_eq!(fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await.0, 200);
        assert!(started.elapsed() >= Duration::from_millis(950), "Retry-After: 1 was not honoured: {:?}", started.elapsed());
    }

    /// RFC 9110 §10.2.3: `Retry-After` may be an HTTP-date.
    #[tokio::test(flavor = "multi_thread")]
    async fn retry_after_as_a_date_is_waited_for() {
        let origin = flaky(1, || {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
            status(503, &format!("retry-after: {}\r\n", HTTPDate::format(now + 2)))
        })
        .await;
        let started = Instant::now();
        assert_eq!(fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await.0, 200);
        // Whole seconds: a date two seconds ahead is at least one second off.
        assert!(started.elapsed() >= Duration::from_millis(950), "the HTTP-date was not honoured: {:?}", started.elapsed());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retry_after_past_the_cap_returns_the_response() {
        let origin = flaky(1, || status(503, "retry-after: 120\r\n")).await;
        let started = Instant::now();
        let (code, _) = fetch(&retrying(RetryPolicy { max_retry_after: 60.0, ..quick() }), Request::new(Method::GET, origin.url("/"))).await;
        assert_eq!(code, 503);
        assert_eq!(origin.seen().len(), 1);
        assert!(started.elapsed() < Duration::from_secs(2), "a wait past the cap must not be taken");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_post_is_not_retried_unless_allowed() {
        let origin = flaky(1, || status(503, "")).await;
        let (code, _) = fetch(&retrying(quick()), Request::new(Method::POST, origin.url("/")).with_body("once")).await;
        assert_eq!(code, 503, "POST is not idempotent (RFC 9110 §9.2.2)");
        assert_eq!(origin.seen().len(), 1);

        let origin = flaky(1, || status(503, "")).await;
        let (code, _) =
            fetch(&retrying(RetryPolicy { idempotent_only: false, ..quick() }), Request::new(Method::POST, origin.url("/")).with_body("twice")).await;
        assert_eq!(code, 200);
        let seen = origin.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].body, b"twice", "the retry carries the whole body again");
    }

    /// RFC 9110 §9.2.2: a client SHOULD NOT retry a request whose method it
    /// does not know to be idempotent, and an extension method is one it
    /// cannot know about (whatever its own specification says).
    #[tokio::test(flavor = "multi_thread")]
    async fn an_extension_method_is_not_retried_unless_allowed() {
        let method: Method = "PROPFIND".parse().expect("PROPFIND is a token");

        let origin = flaky(1, || status(503, "")).await;
        let (code, _) = fetch(&retrying(quick()), Request::new(method, origin.url("/"))).await;
        assert_eq!(code, 503, "an extension method is not known to be idempotent");
        assert_eq!(origin.seen().len(), 1);

        let origin = flaky(1, || status(503, "")).await;
        let (code, _) = fetch(&retrying(RetryPolicy { idempotent_only: false, ..quick() }), Request::new(method, origin.url("/")).with_body("again")).await;
        assert_eq!(code, 200);
        let seen = origin.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].method, "PROPFIND", "the retry keeps the method as written");
        assert_eq!(seen[1].body, b"again");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn idempotent_methods_with_a_body_are_retried() {
        let origin = flaky(1, || status(503, "")).await;
        assert_eq!(fetch(&retrying(quick()), Request::new(Method::PUT, origin.url("/")).with_body("data")).await.0, 200);
        assert_eq!(origin.seen().iter().map(|head| head.body.clone()).collect::<Vec<_>>(), vec![b"data".to_vec(), b"data".to_vec()]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_streamed_body_is_not_retried() {
        let origin = flaky(1, || status(503, "")).await;
        let (sender, stream) = BodyStream::channel(1, Some(4));
        tokio::spawn(async move {
            let _ = sender.send(&b"data"[..]).await;
        });
        let (code, _) = fetch(&retrying(quick()), Request::new(Method::PUT, origin.url("/")).with_body(Body::Stream(stream))).await;
        assert_eq!(code, 503, "a streamed body cannot be sent twice");
        assert_eq!(origin.seen().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_failure_is_retried() {
        // The first connection is closed without an answer.
        let count = Arc::new(AtomicUsize::new(0));
        let origin = Origin::start(Arc::new(move |_, _| match count.fetch_add(1, Ordering::SeqCst) {
            0 => (Vec::new(), true),
            _ => (ok("second"), false),
        }))
        .await;
        assert_eq!(fetch(&retrying(quick()), Request::new(Method::GET, origin.url("/"))).await, (200, "second".to_owned()));
        assert_eq!(origin.accepted(), 2);
    }

    #[test]
    fn the_rfc_9110_example_date_formats_as_written() {
        // RFC 9110 §5.6.7's example, used below to build dates.
        assert_eq!(HTTPDate::format(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn retry_after_reads_delay_seconds() {
        assert_eq!(RetryPolicy::retry_after("120", 0), Some(120.0));
        assert_eq!(RetryPolicy::retry_after("0", 0), Some(0.0));
        assert!(RetryPolicy::retry_after("99999999999999999999999", 0).is_some_and(|seconds| seconds > 1e9), "an enormous delay is still a delay");
    }

    /// RFC 9110 §5.6.7: "A recipient that parses a timestamp value in an
    /// HTTP field MUST accept all three HTTP-date formats."
    #[test]
    fn retry_after_reads_all_three_date_formats() {
        let date = 784_111_777;
        for value in ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
            assert_eq!(RetryPolicy::retry_after(value, date - 30), Some(30.0), "{value}");
        }
        assert_eq!(RetryPolicy::retry_after("Sun, 06 Nov 1994 08:49:37 GMT", date + 30), Some(0.0), "a date in the past means now");
    }

    /// RFC 9110 §10.2.3: `Retry-After = HTTP-date / delay-seconds`, and
    /// delay-seconds is `1*DIGIT`.
    #[test]
    fn retry_after_refuses_what_is_neither() {
        for value in ["", "-1", "1.5", "+5", "soon", "0x10", "5 seconds"] {
            assert_eq!(RetryPolicy::retry_after(value, 0), None, "{value:?}");
        }
    }

    #[test]
    fn the_backoff_grows_and_is_capped() {
        let policy = RetryPolicy { backoff: 1.0, max_backoff: 4.0, ..RetryPolicy::default() };
        for _ in 0..20 {
            let first = policy.backoff_for(0);
            assert!(first >= Duration::from_millis(500) && first <= Duration::from_secs(1), "{first:?}");
            let capped = policy.backoff_for(10);
            assert!(capped >= Duration::from_secs(2) && capped <= Duration::from_secs(4), "{capped:?}");
        }
    }
}

// ------------------------------------------------------------ 7. authentication

mod authentication {
    //! RFC 9110 §11 (the framework), RFC 7617 (Basic), RFC 7616 (Digest).

    use super::*;
    use soyokaze::auth::Credentials;
    use soyokaze::helpers::{md5::MD5, sha256::SHA256};

    /// RFC 7617 §2's example: Aladdin / open sesame.
    const ALADDIN: &str = "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==";

    fn credentials(origin: &str, username: &str, password: &str) -> HashMap<String, Credentials> {
        HashMap::from([(origin.to_owned(), Credentials::new(username, password))])
    }

    /// Answers 401 with `challenge` until a request carries Authorization.
    fn challenging(challenge: &'static str) -> Script {
        Arc::new(move |head: &Head, _| match head.header("authorization") {
            None => (status(401, &format!("www-authenticate: {challenge}\r\n")), false),
            Some(_) => (ok("in"), false),
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn basic_is_not_sent_over_plaintext_by_default() {
        let origin = Origin::start(challenging("Basic realm=\"x\"")).await;
        let client = plain(ClientConfig { credentials: credentials(&origin.url("/"), "Aladdin", "open sesame"), ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 401, "the password would cross the wire in the clear");
        assert_eq!(origin.seen().len(), 1);
        assert!(origin.seen()[0].header("authorization").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn basic_over_plaintext_is_sent_when_allowed() {
        let origin = Origin::start(challenging("Basic realm=\"x\"")).await;
        let client =
            plain(ClientConfig { credentials: credentials(&origin.url("/"), "Aladdin", "open sesame"), basic_over_plaintext: true, ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await, (200, "in".to_owned()));
        let seen = origin.seen();
        assert_eq!(seen.len(), 2, "answered exactly once");
        assert_eq!(seen[1].header("authorization"), Some(ALADDIN));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_401_is_returned_rather_than_answered_again() {
        let origin = Origin::start(Arc::new(|_, _| (status(401, "www-authenticate: Basic realm=\"x\"\r\n"), false))).await;
        let client =
            plain(ClientConfig { credentials: credentials(&origin.url("/"), "Aladdin", "wrong"), basic_over_plaintext: true, ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 401);
        assert_eq!(origin.seen().len(), 2, "wrong credentials must not loop");
    }

    /// RFC 9110 §11.6.1: a client that receives a challenge may answer it, and
    /// §11.4 has the credentials apply to the whole protection space, not only
    /// to the request challenged. A streamed body cannot be sent again, so the
    /// first request gets its 401 back, but the next one carries the answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_challenge_to_a_streamed_request_is_answered_by_the_next_one() {
        let origin = Origin::start(challenging("Basic realm=\"x\"")).await;
        let client =
            plain(ClientConfig { credentials: credentials(&origin.url("/"), "Aladdin", "open sesame"), basic_over_plaintext: true, ..ClientConfig::default() });
        let upload = || {
            let stream = soyokaze::types::BodyStream::new(std::io::Cursor::new(b"abc".to_vec()), Some(3));
            Request::new(Method::POST, origin.url("/")).with_body(Body::Stream(stream))
        };

        assert_eq!(fetch(&client, upload()).await.0, 401, "the body cannot be sent again");
        assert_eq!(fetch(&client, upload()).await, (200, "in".to_owned()));
        let seen = origin.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].header("authorization"), Some(ALADDIN));
    }

    /// RFC 6455 §4.1: the opening handshake is an HTTP request, and
    /// RFC 9110 §11.6.1 lets it carry credentials; a `wss` URL belongs to
    /// the protection space of the `https` origin of the same host and
    /// port, so the credentials listed for that origin answer it.
    #[test]
    fn a_websocket_url_is_answered_with_its_http_origins_credentials() {
        let client = Client::new(ClientConfig { credentials: credentials("https://chat.test/", "Aladdin", "open sesame"), ..ClientConfig::default() });
        let url = URL::parse("wss://chat.test/room").expect("no URL");
        let challenge: soyokaze::Message = Response::new(401).with_header("www-authenticate", "Basic realm=\"x\"").into();

        assert!(client.challenged(&url, &challenge).expect("the challenge failed"), "the wss URL did not find the https origin's credentials");
        let mut headers = soyokaze::Headers::new();
        client.authorize(&url, Method::GET, &mut headers).expect("authorize failed");
        assert_eq!(headers.get("authorization"), Some(ALADDIN));

        // A ws key is the http origin, as a wss key is the https one.
        let client = Client::new(ClientConfig {
            credentials: credentials("ws://chat.test:8080/", "Aladdin", "open sesame"),
            basic_over_plaintext: true,
            ..ClientConfig::default()
        });
        let url = URL::parse("http://chat.test:8080/").expect("no URL");
        assert!(client.challenged(&url, &challenge).expect("the challenge failed"), "a ws key must stand for its http origin");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_for_another_origin_are_not_used() {
        let origin = Origin::start(challenging("Basic realm=\"x\"")).await;
        let client = plain(ClientConfig {
            credentials: credentials("http://127.0.0.1:1/", "Aladdin", "open sesame"),
            basic_over_plaintext: true,
            ..ClientConfig::default()
        });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 401);
        assert_eq!(origin.seen().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_carrying_authorization_is_left_alone() {
        let origin = Origin::start(challenging("Basic realm=\"x\"")).await;
        let client =
            plain(ClientConfig { credentials: credentials(&origin.url("/"), "Aladdin", "open sesame"), basic_over_plaintext: true, ..ClientConfig::default() });

        fetch(&client, Request::new(Method::GET, origin.url("/")).with_header("authorization", "Bearer mine")).await;
        assert_eq!(origin.seen()[0].header("authorization"), Some("Bearer mine"));
    }

    #[cfg(feature = "tls")]
    #[tokio::test(flavor = "multi_thread")]
    async fn basic_over_https_is_answered_once_and_then_sent_unprompted() {
        let issued = super::mutual_tls::issue("localhost");
        let seen: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
        let log = seen.clone();
        let handler = Answer::new(move |request| {
            let authorization = request.headers.get("authorization").map(str::to_owned);
            log.lock().expect("poisoned").push(authorization.clone());
            match authorization.as_deref() {
                Some(ALADDIN) => Response::new(200).with_body("in"),
                _ => Response::new(401).with_header("www-authenticate", "Basic realm=\"x\", charset=\"UTF-8\""),
            }
        });
        let server = Server::new(ServerConfig {
            versions: vec![Version::V2_0, Version::V1_1],
            identity: Some(soyokaze::Identity::new(vec![issued.der.clone()], issued.key.clone())),
            ..ServerConfig::default()
        });
        let handle = server.serve(handler, &[Port::TCP(0)]).await.expect("no port");
        let url = format!("https://localhost:{}/", handle.address().expect("no address").port());

        let (resolver, _) = Pinned::new(&["localhost"]);
        let client = Client::new(ClientConfig {
            roots: Some(vec![issued.der.clone()]),
            resolver,
            credentials: credentials(&url, "Aladdin", "open sesame"),
            ..ClientConfig::default()
        });

        assert_eq!(fetch(&client, Request::new(Method::GET, url.clone())).await, (200, "in".to_owned()));
        assert_eq!(fetch(&client, Request::new(Method::GET, format!("{url}other"))).await, (200, "in".to_owned()));

        // RFC 7617 §2.2: a client MAY send the credentials preemptively
        // within the protection space it learned.
        assert_eq!(seen.lock().expect("poisoned").clone(), vec![None, Some(ALADDIN.to_owned()), Some(ALADDIN.to_owned())]);
        handle.close(Some(1.0)).await;
    }

    /// The parameters of a Digest `Authorization` value.
    fn digest_parameters(value: &str) -> HashMap<String, String> {
        let rest = value.strip_prefix("Digest ").expect("not a Digest credential");
        let mut parameters = HashMap::new();
        let mut text = rest;
        while !text.is_empty() {
            let (name, after) = text.split_once('=').expect("a parameter without a value");
            let name = name.trim().trim_start_matches(',').trim().to_ascii_lowercase();
            let (value, after) = match after.strip_prefix('"') {
                Some(quoted) => {
                    let end = quoted.find('"').expect("an unterminated quoted string");
                    (quoted[..end].to_owned(), &quoted[end + 1..])
                }
                None => {
                    let end = after.find(',').unwrap_or(after.len());
                    (after[..end].trim().to_owned(), &after[end..])
                }
            };
            parameters.insert(name, value);
            text = after.trim_start_matches([',', ' ']);
        }
        parameters
    }

    /// RFC 7616 §3.4.1 with qop=auth:
    /// response = KD(H(A1), nonce:nc:cnonce:qop:H(A2)),
    /// A1 = username:realm:password, A2 = method:uri.
    fn expected_response(hash: fn(&[u8]) -> String, username: &str, password: &str, method: &str, parameters: &HashMap<String, String>) -> String {
        let field = |name: &str| parameters.get(name).map(String::as_str).unwrap_or_else(|| panic!("no {name}"));
        let a1 = hash(format!("{username}:{}:{password}", field("realm")).as_bytes());
        let a2 = hash(format!("{method}:{}", field("uri")).as_bytes());
        hash(format!("{a1}:{}:{}:{}:{}:{a2}", field("nonce"), field("nc"), field("cnonce"), field("qop")).as_bytes())
    }

    fn sha256_hex(input: &[u8]) -> String {
        hex(&SHA256::digest(input))
    }

    fn md5_hex(input: &[u8]) -> String {
        hex(&MD5::digest(input))
    }

    /// RFC 7616 §3.9.1's challenge, offering SHA-256 and MD5.
    const RFC_REALM: &str = "http-auth@example.org";
    const RFC_NONCE: &str = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
    const RFC_OPAQUE: &str = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS";

    #[test]
    fn the_independent_digest_reproduces_the_rfc_7616_examples() {
        // RFC 7616 §3.9.1, so the computation the tests below rely on is
        // itself checked against the specification.
        let parameters: HashMap<String, String> = [
            ("realm", RFC_REALM),
            ("nonce", RFC_NONCE),
            ("uri", "/dir/index.html"),
            ("nc", "00000001"),
            ("cnonce", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"),
            ("qop", "auth"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
        assert_eq!(expected_response(md5_hex, "Mufasa", "Circle of Life", "GET", &parameters), "8ca523f5e9506fed4657c9700eebdbec");
        assert_eq!(
            expected_response(sha256_hex, "Mufasa", "Circle of Life", "GET", &parameters),
            "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
        );
    }

    async fn digest_origin(challenge: String, hash: fn(&[u8]) -> String) -> (Origin, Arc<Mutex<Vec<bool>>>) {
        let verdicts: Arc<Mutex<Vec<bool>>> = Arc::default();
        let log = verdicts.clone();
        let origin = Origin::start(Arc::new(move |head: &Head, _| match head.header("authorization") {
            Some(value) if value.starts_with("Digest ") => {
                let parameters = digest_parameters(value);
                let right = parameters.get("response") == Some(&expected_response(hash, "Mufasa", "Circle of Life", &head.method, &parameters));
                log.lock().expect("poisoned").push(right);
                match right {
                    true => (ok("in"), false),
                    false => (status(401, &format!("www-authenticate: {challenge}\r\n")), false),
                }
            }
            _ => (status(401, &format!("www-authenticate: {challenge}\r\n")), false),
        }))
        .await;
        (origin, verdicts)
    }

    async fn digest(algorithm_challenge: String, hash: fn(&[u8]) -> String, algorithm: &str) {
        let (origin, verdicts) = digest_origin(algorithm_challenge, hash).await;
        let client = plain(ClientConfig { credentials: credentials(&origin.url("/"), "Mufasa", "Circle of Life"), ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/dir/index.html"))).await, (200, "in".to_owned()));
        assert_eq!(fetch(&client, Request::new(Method::POST, origin.url("/dir/form?x=1")).with_body("b")).await, (200, "in".to_owned()));

        let seen = origin.seen();
        assert_eq!(seen.len(), 3, "one challenge, then the answer, then a preemptive request");
        assert_eq!(verdicts.lock().expect("poisoned").clone(), vec![true, true], "each response value must be the RFC 7616 §3.4.1 digest");

        let first = digest_parameters(seen[1].header("authorization").expect("no answer"));
        let second = digest_parameters(seen[2].header("authorization").expect("no preemptive credential"));
        assert_eq!(first.get("algorithm").map(String::as_str), Some(algorithm));
        assert_eq!(first.get("qop").map(String::as_str), Some("auth"));
        assert_eq!(first.get("realm").map(String::as_str), Some(RFC_REALM));
        assert_eq!(first.get("nonce").map(String::as_str), Some(RFC_NONCE));
        // RFC 7616 §3.4: opaque is returned unchanged.
        assert_eq!(first.get("opaque").map(String::as_str), Some(RFC_OPAQUE));
        assert_eq!(first.get("uri").map(String::as_str), Some("/dir/index.html"), "uri is the request-target");
        assert_eq!(second.get("uri").map(String::as_str), Some("/dir/form?x=1"));
        // RFC 7616 §3.4: nc is 8LHEX and increases with each request that
        // reuses the nonce.
        assert_eq!(first.get("nc").map(String::as_str), Some("00000001"));
        assert_eq!(second.get("nc").map(String::as_str), Some("00000002"));
        assert!(first.get("cnonce").is_some_and(|cnonce| !cnonce.is_empty()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn digest_sha256_offered_first_is_answered_per_rfc_7616() {
        // RFC 7616 §3.7: the server lists its challenges "in order of
        // preference", and the client "SHOULD use the first challenge it
        // supports"; here that is SHA-256, as in §3.9.1.
        let challenge = format!(
            "Digest realm=\"{RFC_REALM}\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"{RFC_NONCE}\", opaque=\"{RFC_OPAQUE}\", Digest realm=\"{RFC_REALM}\", qop=\"auth, auth-int\", algorithm=MD5, nonce=\"{RFC_NONCE}\", opaque=\"{RFC_OPAQUE}\""
        );
        digest(challenge, sha256_hex, "SHA-256").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn digest_md5_is_answered_per_rfc_7616() {
        let challenge = format!("Digest realm=\"{RFC_REALM}\", qop=\"auth\", algorithm=MD5, nonce=\"{RFC_NONCE}\", opaque=\"{RFC_OPAQUE}\"");
        digest(challenge, md5_hex, "MD5").await;
    }

    /// RFC 9110 §15.4 (and §11.6.2 for the protection space): credentials
    /// for one origin never go to another, a redirect's included.
    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_never_follow_a_redirect_to_another_origin() {
        let other = Origin::start(Arc::new(|_, _| (ok("elsewhere"), false))).await;
        let elsewhere = other.url("/landing");
        let challenge = format!("Digest realm=\"{RFC_REALM}\", qop=\"auth\", algorithm=SHA-256, nonce=\"{RFC_NONCE}\"");
        let origin = Origin::start(Arc::new(move |head: &Head, _| match head.header("authorization") {
            Some(_) => (status(302, &format!("location: {elsewhere}\r\n")), false),
            None => (status(401, &format!("www-authenticate: {challenge}\r\n")), false),
        }))
        .await;
        let client =
            plain(ClientConfig { credentials: credentials(&origin.url("/"), "Mufasa", "Circle of Life"), max_redirects: 3, ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/start"))).await, (200, "elsewhere".to_owned()));
        assert!(origin.seen()[1].header("authorization").is_some(), "the origin that challenged was answered");
        assert!(other.seen()[0].header("authorization").is_none(), "the credentials must not reach another origin");

        fetch(&client, Request::new(Method::GET, other.url("/direct"))).await;
        assert!(other.seen()[1].header("authorization").is_none(), "nor be sent there unprompted");
    }
}

// ------------------------------------------------------------ 8. resolver

mod resolver {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_custom_resolver_is_used_for_names() {
        let origin = Origin::start(Arc::new(|_, _| (ok("resolved"), false))).await;
        let (resolver, asked) = Pinned::new(&["example.test"]);
        let client = plain(ClientConfig { resolver, ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, format!("http://example.test:{}/", origin.port))).await, (200, "resolved".to_owned()));
        assert_eq!(asked.lock().expect("poisoned").clone(), vec!["example.test".to_owned()]);
        assert_eq!(origin.seen()[0].header("host"), Some(format!("example.test:{}", origin.port).as_str()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ip_literal_never_reaches_the_resolver() {
        let origin = Origin::start(Arc::new(|_, _| (ok("literal"), false))).await;
        let (resolver, asked) = Pinned::new(&[]);
        let client = plain(ClientConfig { resolver, ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 200);
        assert!(asked.lock().expect("poisoned").is_empty(), "an IP literal must not be handed to the resolver");

        let resolved = within(client.resolve("::1", 8080)).await.expect("a literal always resolves");
        assert_eq!(resolved, vec![SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 8080))]);
        assert!(asked.lock().expect("poisoned").is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_resolver_failure_fails_the_request() {
        let (resolver, _) = Pinned::new(&[]);
        let client = plain(ClientConfig { resolver, ..ClientConfig::default() });
        assert!(within(client.send(Request::new(Method::GET, "http://nowhere.test/"))).await.is_err());
    }
}

// ------------------------------------------------------------ 9. 1xx

mod informational {
    //! RFC 9110 §15.2 and RFC 8297 (`103 Early Hints`).

    use super::*;
    use bytes::BytesMut;
    use soyokaze::codecs::fields::HeaderField;
    use soyokaze::codecs::hpack::Encoder;
    use soyokaze::types::StreamID;
    use soyokaze::versions::h2::{Frame, PREFACE, Settings};

    #[tokio::test(flavor = "multi_thread")]
    async fn early_hints_over_http_1_1_reach_the_caller() {
        let origin = Origin::start(Arc::new(|_, _| {
            (b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec(), false)
        }))
        .await;

        let mut response = within(plain(ClientConfig::default()).send(Request::new(Method::GET, origin.url("/")))).await.expect("the request failed");
        assert_eq!(response.status_code, 200);
        assert_eq!(within(response.text()).await.expect("no body"), "ok");
        assert_eq!(response.informational.len(), 1);
        assert_eq!(response.informational[0].status_code, 103);
        assert_eq!(response.informational[0].headers.get("link"), Some("</style.css>; rel=preload; as=style"));
    }

    /// A scripted HTTP/2 server (prior knowledge, cleartext): answers each
    /// request with what `script` gives for (connection, stream).
    pub struct RawH2 {
        pub port: u16,
        pub accepted: Arc<AtomicUsize>,
        pub requests: Arc<Mutex<Vec<(usize, u64)>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for RawH2 {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub type H2Script = Arc<dyn Fn(usize, u64, &mut Encoder) -> Vec<Frame> + Send + Sync>;

    pub fn block(encoder: &mut Encoder, fields: &[(&str, &str)]) -> bytes::Bytes {
        let fields: Vec<HeaderField> = fields.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
        encoder.encode(&fields).into()
    }

    impl RawH2 {
        pub async fn start(settings: Vec<(u16, u32)>, script: H2Script) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
            let port = listener.local_addr().expect("no address").port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let (counter, log) = (accepted.clone(), requests.clone());

            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let connection = counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(Self::serve(stream, connection, settings.clone(), script.clone(), log.clone()));
                }
            });

            Self { port, accepted, requests, task }
        }

        async fn serve(mut stream: TcpStream, connection: usize, settings: Vec<(u16, u32)>, script: H2Script, log: Arc<Mutex<Vec<(usize, u64)>>>) {
            let mut buffer = BytesMut::new();
            while buffer.len() < PREFACE.len() {
                if stream.read_buf(&mut buffer).await.unwrap_or(0) == 0 {
                    return;
                }
            }
            if &buffer[..PREFACE.len()] != PREFACE {
                return;
            }
            let _ = buffer.split_to(PREFACE.len());

            let mut out = BytesMut::new();
            Frame::Settings { ack: false, params: settings }.encode_into(&mut out);
            if stream.write_all(&out).await.is_err() {
                return;
            }

            let mut encoder = Encoder::new();
            loop {
                let mut out = BytesMut::new();
                while let Ok(Some((frame, _))) = Frame::take(&mut buffer, Settings::MAXIMUM_FRAME_SIZE) {
                    match frame {
                        Ok(Frame::Settings { ack: false, .. }) => Frame::Settings { ack: true, params: Vec::new() }.encode_into(&mut out),
                        Ok(Frame::Ping { ack: false, payload }) => Frame::Ping { ack: true, payload }.encode_into(&mut out),
                        Ok(Frame::Headers { stream_id, .. }) => {
                            log.lock().expect("poisoned").push((connection, stream_id.0));
                            for frame in script(connection, stream_id.0, &mut encoder) {
                                frame.encode_into(&mut out);
                            }
                        }
                        _ => {}
                    }
                }
                if !out.is_empty() && stream.write_all(&out).await.is_err() {
                    return;
                }
                if stream.read_buf(&mut buffer).await.unwrap_or(0) == 0 {
                    return;
                }
            }
        }
    }

    pub fn h2_client() -> Client {
        Client::new(ClientConfig { versions: vec![Version::V2_0], secure: false, ..ClientConfig::default() })
    }

    pub fn answer(encoder: &mut Encoder, stream_id: u64, body: &'static str) -> Vec<Frame> {
        vec![
            Frame::Headers {
                stream_id: StreamID(stream_id),
                end_stream: false,
                end_headers: true,
                dependency: None,
                block: block(encoder, &[(":status", "200"), ("content-length", &body.len().to_string())]),
            },
            Frame::Data { stream_id: StreamID(stream_id), end_stream: true, data: bytes::Bytes::from_static(body.as_bytes()) },
        ]
    }

    /// RFC 9113 §8.1: a response is zero or more informational field
    /// sections, then the final one.
    #[tokio::test(flavor = "multi_thread")]
    async fn early_hints_over_http_2_reach_the_caller() {
        let server = RawH2::start(
            Vec::new(),
            Arc::new(|_, stream_id, encoder| {
                let mut frames = vec![Frame::Headers {
                    stream_id: StreamID(stream_id),
                    end_stream: false,
                    end_headers: true,
                    dependency: None,
                    block: block(encoder, &[(":status", "103"), ("link", "</app.js>; rel=preload; as=script")]),
                }];
                frames.extend(answer(encoder, stream_id, "ok"));
                frames
            }),
        )
        .await;

        let mut response = within(h2_client().send(Request::new(Method::GET, format!("http://127.0.0.1:{}/", server.port)))).await.expect("the request failed");
        assert_eq!((response.status_code, response.version), (200, Version::V2_0));
        assert_eq!(within(response.text()).await.expect("no body"), "ok");
        assert_eq!(response.informational.len(), 1, "the 103 is handed back with the final response");
        assert_eq!(response.informational[0].status_code, 103);
        assert_eq!(response.informational[0].headers.get("link"), Some("</app.js>; rel=preload; as=script"));
    }
}

// ------------------------------------------------------------ 10. Expect

mod expect_continue {
    //! RFC 9110 §10.1.1: a client that sends `Expect: 100-continue` waits for
    //! `100 Continue` (or a while) before the content, and a final status
    //! instead means the content is not wanted.

    use super::*;

    /// A one-connection-at-a-time server running `script` on each
    /// connection, counting them.
    async fn scripted<F, Fut>(script: F) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connection = counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(script(stream, connection));
            }
        });
        (port, accepted, task)
    }

    /// Whether anything arrives within `wait`, with what was already read.
    async fn arrives(stream: &mut TcpStream, buffer: &mut Vec<u8>, wait: Duration) -> bool {
        if !buffer.is_empty() {
            return true;
        }
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => {
                buffer.extend_from_slice(&chunk[..read]);
                true
            }
            _ => false,
        }
    }

    fn expecting(url: String) -> Request {
        Request::new(Method::POST, url).with_header("expect", "100-continue").with_body("hello")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_content_waits_for_100_continue() {
        let early: Arc<Mutex<Option<bool>>> = Arc::default();
        let log = early.clone();
        let (port, _, task) = scripted(move |mut stream, _| {
            let log = log.clone();
            async move {
                let mut buffer = Vec::new();
                let Some(head) = read_head(&mut stream, &mut buffer).await else {
                    return;
                };
                assert_eq!(head.header("expect"), Some("100-continue"));
                let sent_early = arrives(&mut stream, &mut buffer, Duration::from_millis(300)).await;
                *log.lock().expect("poisoned") = Some(sent_early);
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                let body = read_body(&mut stream, &mut buffer, 5).await.unwrap_or_default();
                let _ = stream.write_all(&ok(&String::from_utf8_lossy(&body))).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await;

        let client = plain(ClientConfig { expect_timeout: 10.0, ..ClientConfig::default() });
        let started = Instant::now();
        assert_eq!(fetch(&client, expecting(format!("http://127.0.0.1:{port}/"))).await, (200, "hello".to_owned()));
        assert_eq!(*early.lock().expect("poisoned"), Some(false), "the content went out before 100 Continue");
        assert!(started.elapsed() < Duration::from_secs(5), "the 100 must end the wait, not the timeout");
        task.abort();
    }

    /// RFC 9110 §10.1.1: "a client ... is not required to wait for any
    /// specific length of time; such a client MAY proceed to send the
    /// content even if it has not yet received a response."
    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_server_gets_the_content_after_the_expect_timeout() {
        let waited: Arc<Mutex<Option<Duration>>> = Arc::default();
        let log = waited.clone();
        let (port, _, task) = scripted(move |mut stream, _| {
            let log = log.clone();
            async move {
                let mut buffer = Vec::new();
                if read_head(&mut stream, &mut buffer).await.is_none() {
                    return;
                }
                let started = Instant::now();
                let body = read_body(&mut stream, &mut buffer, 5).await.unwrap_or_default();
                *log.lock().expect("poisoned") = Some(started.elapsed());
                let _ = stream.write_all(&ok(&String::from_utf8_lossy(&body))).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await;

        let client = plain(ClientConfig { expect_timeout: 0.5, ..ClientConfig::default() });
        assert_eq!(fetch(&client, expecting(format!("http://127.0.0.1:{port}/"))).await, (200, "hello".to_owned()));
        let waited = waited.lock().expect("poisoned").expect("the body never came");
        assert!(waited >= Duration::from_millis(400), "the content did not wait for the timeout: {waited:?}");
        assert!(waited < Duration::from_secs(3), "the content waited far past the timeout: {waited:?}");
        task.abort();
    }

    /// RFC 9110 §15.2: a client must be able to take 1xx responses it does
    /// not expect. A 103 (RFC 8297) ahead of the 100 is one more interim
    /// response; the wait goes on until the 100 arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_early_hint_before_the_100_is_taken_in_stride() {
        let (port, _, task) = scripted(move |mut stream, _| async move {
            let mut buffer = Vec::new();
            if read_head(&mut stream, &mut buffer).await.is_none() {
                return;
            }
            let _ = stream.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n").await;
            let _ = stream.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n").await;
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            let body = read_body(&mut stream, &mut buffer, 5).await.unwrap_or_default();
            let _ = stream.write_all(&ok(&String::from_utf8_lossy(&body))).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;

        let client = plain(ClientConfig { expect_timeout: 10.0, ..ClientConfig::default() });
        assert_eq!(fetch(&client, expecting(format!("http://127.0.0.1:{port}/"))).await, (200, "hello".to_owned()));
        task.abort();
    }

    /// A server that answers Expect with nothing but interim responses
    /// cannot keep the client waiting, or stashing, for ever.
    #[tokio::test(flavor = "multi_thread")]
    async fn endless_interim_responses_end_the_wait_with_an_error() {
        let (port, _, task) = scripted(move |mut stream, _| async move {
            let mut buffer = Vec::new();
            if read_head(&mut stream, &mut buffer).await.is_none() {
                return;
            }
            for _ in 0..1000 {
                if stream.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n").await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;

        let client = plain(ClientConfig { expect_timeout: 10.0, ..ClientConfig::default() });
        let result = tokio::time::timeout(Duration::from_secs(5), client.send(expecting(format!("http://127.0.0.1:{port}/")))).await;
        assert!(matches!(result, Ok(Err(_))), "the client did not give up: {:?}", result.map(|result| result.map(|response| response.status_code)));
        task.abort();
    }

    async fn final_first(code: u16) {
        // Connection 0 gives its verdict on its own task, after the final
        // status is out, so it can come after the second request is
        // answered: the test waits for it instead of looking at a moment.
        let (verdicts, mut verdict) = tokio::sync::mpsc::unbounded_channel::<bool>();
        let (port, accepted, task) = scripted(move |mut stream, connection| {
            let verdicts = verdicts.clone();
            async move {
                let mut buffer = Vec::new();
                let Some(head) = read_head(&mut stream, &mut buffer).await else {
                    return;
                };
                if connection == 0 {
                    let _ = stream.write_all(&status(code, "www-authenticate: Basic realm=\"x\"\r\n")).await;
                    let sent = arrives(&mut stream, &mut buffer, Duration::from_millis(500)).await;
                    let _ = verdicts.send(sent);
                    let _ = stream.read(&mut [0u8; 16]).await;
                } else {
                    let length = head.header("content-length").and_then(|value| value.parse().ok()).unwrap_or(0);
                    let _ = read_body(&mut stream, &mut buffer, length).await;
                    let _ = stream.write_all(&ok("fresh")).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        })
        .await;

        let client = plain(ClientConfig { expect_timeout: 10.0, ..ClientConfig::default() });
        let started = Instant::now();
        let (got, _) = fetch(&client, expecting(format!("http://127.0.0.1:{port}/"))).await;
        assert_eq!(got, code, "the final status is the response");
        assert!(started.elapsed() < Duration::from_secs(5), "a final status must end the wait");

        assert_eq!(fetch(&client, Request::new(Method::GET, format!("http://127.0.0.1:{port}/"))).await, (200, "fresh".to_owned()));
        let sent = tokio::time::timeout(Duration::from_secs(5), verdict.recv()).await.expect("connection 0 never gave its verdict");
        assert_eq!(sent, Some(false), "the content must not follow a final status");
        // The server still waits for content that will not come, so the
        // connection cannot carry another request (RFC 9112 §9.6 framing is
        // lost).
        assert_eq!(accepted.load(Ordering::SeqCst), 2, "the connection must not be reused");
        task.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_417_first_means_the_content_is_never_sent() {
        final_first(417).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_401_first_means_the_content_is_never_sent() {
        final_first(401).await;
    }

    #[test]
    fn the_default_expect_timeout_is_one_second() {
        assert_eq!(ClientConfig::default().expect_timeout, ClientConfig::EXPECT_TIMEOUT);
        let seconds = ClientConfig::default().expect_timeout;
        assert!(seconds > 0.0 && seconds <= 5.0, "a default that waits for 100 Continue, but not for long: {seconds}");
    }
}

// ------------------------------------------------------------ 11. HTTP/2 sharing

mod multiplexing {
    //! RFC 9113 §9.1: "Clients SHOULD NOT open more than one HTTP/2
    //! connection to a given host and port pair" — up to the server's
    //! `SETTINGS_MAX_CONCURRENT_STREAMS` (§6.5.2) — and §6.8: after GOAWAY
    //! no new stream may open on the connection.

    use super::informational::{RawH2, answer, h2_client};
    use super::*;
    use soyokaze::types::StreamID;
    use soyokaze::versions::h2::{Code, Frame};

    /// A cleartext HTTP/2 server allowing `streams` at once, whose handler
    /// takes a while and notes the client address of every request.
    async fn slow_server(streams: u32) -> (soyokaze::ServerHandle, Arc<Mutex<Vec<Option<SocketAddr>>>>) {
        #[derive(Clone)]
        struct Slow(Arc<Mutex<Vec<Option<SocketAddr>>>>);
        impl Handler for Slow {
            async fn on_request(&self, request: Request) -> Response {
                self.0.lock().expect("poisoned").push(request.client);
                tokio::time::sleep(Duration::from_millis(400)).await;
                Response::new(200).with_body("slow")
            }
        }

        let clients: Arc<Mutex<Vec<Option<SocketAddr>>>> = Arc::default();
        let mut config = ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() };
        config.limits.message.max_concurrent_streams = streams;
        let handle = Server::new(config).serve(Slow(clients.clone()), &[Port::TCP(0)]).await.expect("no port");
        (handle, clients)
    }

    fn connections(clients: &[Option<SocketAddr>]) -> usize {
        let mut ports: Vec<u16> = clients.iter().map(|client| client.expect("a TCP request has a client address").port()).collect();
        ports.sort_unstable();
        ports.dedup();
        ports.len()
    }

    async fn concurrently(client: &Arc<Client>, url: &str, count: usize) {
        let tasks: Vec<_> = (0..count)
            .map(|_| {
                let (client, url) = (client.clone(), url.to_owned());
                tokio::spawn(async move { fetch(&client, Request::new(Method::GET, url)).await })
            })
            .collect();
        for task in tasks {
            assert_eq!(task.await.expect("a request panicked"), (200, "slow".to_owned()));
        }
    }

    async fn sharing(limit: u32, concurrent: usize) {
        let (handle, clients) = slow_server(limit).await;
        let url = format!("http://127.0.0.1:{}/", handle.address().expect("no address").port());
        let client = Arc::new(h2_client());

        fetch(&client, Request::new(Method::GET, url.clone())).await;
        concurrently(&client, &url, concurrent).await;

        let clients = clients.lock().expect("poisoned").clone();
        assert_eq!(clients.len(), concurrent + 1);
        assert_eq!(connections(&clients), 1, "{concurrent} streams fit in the server's limit of {limit} on the connection already open");
        handle.close(Some(1.0)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_requests_well_within_the_stream_limit_share_one_connection() {
        sharing(8, 2).await;
    }

    /// The whole of SETTINGS_MAX_CONCURRENT_STREAMS. `H2Connection::has_room`
    /// counts a lent request both as pending and as an open stream, so only
    /// about half the limit is used before a second connection is opened.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_requests_up_to_the_stream_limit_share_one_connection() {
        sharing(4, 4).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_past_the_stream_limit_open_another_connection() {
        let (handle, clients) = slow_server(2).await;
        let url = format!("http://127.0.0.1:{}/", handle.address().expect("no address").port());
        let client = Arc::new(h2_client());

        fetch(&client, Request::new(Method::GET, url.clone())).await;
        concurrently(&client, &url, 6).await;

        let clients = clients.lock().expect("poisoned").clone();
        let opened = connections(&clients);
        assert!(opened >= 3, "six at once past a limit of two need at least three connections, got {opened}");
        assert!(opened <= 6);
        handle.close(Some(1.0)).await;
    }

    /// RFC 9113 §6.8: a GOAWAY's sender "will not ... accept new streams"
    /// past its last stream ID, so a client opens new streams elsewhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_goaway_new_requests_go_to_a_new_connection() {
        let server = RawH2::start(
            Vec::new(),
            Arc::new(|connection, stream_id, encoder| {
                let mut frames = answer(encoder, stream_id, "ok");
                if connection == 0 {
                    frames.push(Frame::GoAway { last_stream_id: StreamID(stream_id), error_code: Code::NO_ERROR, debug_data: Vec::new() });
                }
                frames
            }),
        )
        .await;
        let client = h2_client();
        let url = format!("http://127.0.0.1:{}/", server.port);

        assert_eq!(fetch(&client, Request::new(Method::GET, url.clone())).await, (200, "ok".to_owned()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(fetch(&client, Request::new(Method::GET, url.clone())).await, (200, "ok".to_owned()));
        assert_eq!(fetch(&client, Request::new(Method::GET, url)).await, (200, "ok".to_owned()));

        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        let requests = server.requests.lock().expect("poisoned").clone();
        assert_eq!(requests.iter().filter(|(connection, _)| *connection == 0).count(), 1, "no stream may open after GOAWAY: {requests:?}");
        // RFC 9113 §5.1.1: client streams are odd and increase.
        assert_eq!(requests.iter().filter(|(connection, _)| *connection == 1).map(|(_, stream)| *stream).collect::<Vec<_>>(), vec![1, 3]);
    }

    /// A cleartext HTTP/2 server whose first `refusing` connections turn
    /// every request away with `refuse`, and which answers on the others.
    async fn refusing(refusing: usize, refuse: fn(u64) -> Frame) -> RawH2 {
        RawH2::start(
            Vec::new(),
            Arc::new(move |connection, stream_id, encoder| match connection < refusing {
                true => vec![refuse(stream_id)],
                false => answer(encoder, stream_id, "ok"),
            }),
        )
        .await
    }

    fn refused_stream(stream_id: u64) -> Frame {
        Frame::RstStream { stream_id: StreamID(stream_id), error_code: Code::REFUSED_STREAM }
    }

    /// RFC 9113 §8.7: "Any request that was sent on the reset stream can be
    /// safely retried" and requests above GOAWAY's last stream "are ...
    /// guaranteed to be safe to retry", "even those with non-idempotent
    /// methods". The refusal here comes on a connection dialled for the
    /// request, so nothing about the pool explains it away.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_the_server_did_not_process_is_sent_again_whatever_its_method() {
        let goaway = |_| Frame::GoAway { last_stream_id: StreamID(0), error_code: Code::NO_ERROR, debug_data: Vec::new() };
        for refuse in [refused_stream as fn(u64) -> Frame, goaway] {
            for method in [Method::GET, Method::POST] {
                let server = refusing(1, refuse).await;
                let request = Request::new(method, format!("http://127.0.0.1:{}/", server.port)).with_body("once");

                assert_eq!(fetch(&h2_client(), request).await, (200, "ok".to_owned()), "{method:?}");
                let requests = server.requests.lock().expect("poisoned").clone();
                assert_eq!(requests, vec![(0, 1), (1, 1)], "sent again once, and not on the connection that refused it");
            }
        }
    }

    /// RFC 9113 §8.7 allows the retry without asking for it: a server that
    /// goes on refusing must not be asked without end.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_that_goes_on_refusing_is_given_up_on() {
        let server = refusing(usize::MAX, refused_stream).await;
        let request = Request::new(Method::GET, format!("http://127.0.0.1:{}/", server.port));

        let refused = within(h2_client().send(request)).await;
        assert!(matches!(refused, Err(Error::Stream { code, .. }) if code == u64::from(Code::REFUSED_STREAM)), "{refused:?}");
        assert_eq!(server.requests.lock().expect("poisoned").len(), 1 + Client::MAX_RESENDS as usize);
    }

    /// Any other code leaves open whether the request was processed (RFC 9113
    /// §8.7, RFC 9110 §9.2.2), so a POST is not sent twice on it; nor is a body
    /// that is gone once it was read.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_may_have_been_processed_or_cannot_be_repeated_is_not_sent_again() {
        let server = refusing(1, |stream_id| Frame::RstStream { stream_id: StreamID(stream_id), error_code: Code::INTERNAL_ERROR }).await;
        let request = Request::new(Method::POST, format!("http://127.0.0.1:{}/", server.port)).with_body("once");
        assert!(within(h2_client().send(request)).await.is_err());
        assert_eq!(server.requests.lock().expect("poisoned").len(), 1);

        let server = refusing(1, refused_stream).await;
        let stream = soyokaze::types::BodyStream::new(std::io::Cursor::new(b"once".to_vec()), None);
        let request = Request::new(Method::POST, format!("http://127.0.0.1:{}/", server.port)).with_body(Body::Stream(stream));
        assert!(within(h2_client().send(request)).await.is_err());
        assert_eq!(server.requests.lock().expect("poisoned").len(), 1);
    }

    /// The code is each version's own: RFC 9114 §8.1 numbers
    /// `H3_REQUEST_REJECTED` 0x010b, and HTTP/2's `REFUSED_STREAM` (0x7, RFC
    /// 9113 §7) is an unknown code over HTTP/3, as 0x010b is over HTTP/2.
    #[cfg(feature = "http3")]
    #[test]
    fn each_version_has_its_own_code_for_an_unprocessed_request() {
        let error = |code| Error::stream(StreamID(1), code, "");
        for (version, code) in [(Version::V2_0, 0x7), (Version::V3_0, 0x010b)] {
            assert!(Client::unprocessed(version, &error(code)));
            assert!(!Client::unprocessed(version, &error(0x7 + 0x010b - code)), "{version}");
            assert!(!Client::unprocessed(version, &Error::Closed));
        }
        assert!(!Client::unprocessed(Version::V1_1, &error(0x7)));
    }
}

// ------------------------------------------------------------ 12. Unix sockets

mod unix_sockets {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_listed_origin_is_reached_over_its_socket_with_its_own_host() {
        let path = std::env::temp_dir().join(format!("soyokaze-client-features-{}-{}.sock", std::process::id(), line!()));
        let _ = std::fs::remove_file(&path);

        let handler = Answer::new(|request| Response::new(200).with_body(format!("{} {}", request.headers.get("host").unwrap_or("-"), request.path())));
        let server = Server::new(ServerConfig { versions: vec![Version::V1_1], ..ServerConfig::default() });
        let handle = server.serve(handler, &[Port::UDS(path.to_string_lossy().into_owned())]).await.expect("the socket did not bind");

        let client = Client::new(ClientConfig {
            unix_sockets: HashMap::from([("http://api.internal/ignored/path".to_owned(), path.clone())]),
            ..ClientConfig::default()
        });
        assert_eq!(fetch(&client, Request::new(Method::GET, "http://api.internal/v1/items")).await, (200, "api.internal /v1/items".to_owned()));

        // Another origin (another port) is not the listed one.
        let other = within(client.send(Request::new(Method::GET, "http://api.internal:8081/"))).await;
        assert!(other.is_err(), "only the listed origin goes over the socket");

        handle.close(Some(1.0)).await;
        let _ = std::fs::remove_file(&path);
    }

    /// RFC 6455 §3 and §4.1: a `ws` URL's handshake is an HTTP request to
    /// the `http` origin of the same host and port, so a socket listed for
    /// that origin carries it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_websocket_url_reaches_the_socket_of_its_http_origin() {
        const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        let path = std::env::temp_dir().join(format!("soyokaze-client-features-{}-{}.sock", std::process::id(), line!()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket did not bind");

        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = Vec::new();
            let Some(head) = read_head(&mut stream, &mut buffer).await else {
                return;
            };
            let key = head.header("sec-websocket-key").unwrap_or("").to_owned();
            let accept = soyokaze::codecs::base64::Base64::encode(&soyokaze::helpers::sha1::SHA1::digest(format!("{key}{GUID}").as_bytes()));
            let answer = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
            let _ = stream.write_all(answer.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = Client::new(ClientConfig { unix_sockets: HashMap::from([("http://chat.internal/".to_owned(), path.clone())]), ..ClientConfig::default() });
        let socket = within(client.websocket("ws://chat.internal/room")).await.expect("the ws URL did not go over the socket listed for its http origin");

        drop(socket);
        task.abort();
        let _ = std::fs::remove_file(&path);
    }
}

// ------------------------------------------------------------ 13. redirects

mod redirects {
    //! RFC 9110 §15.4: following a redirect, and what does not cross to
    //! another origin.

    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    struct Seen {
        from: String,
        to: String,
        status: u16,
        method: Method,
        hop: u32,
    }

    fn recording(allow: bool) -> (soyokaze::api::client::RedirectPolicy, Arc<Mutex<Vec<Seen>>>) {
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = seen.clone();
        let policy: soyokaze::api::client::RedirectPolicy = Arc::new(move |redirect: &soyokaze::api::client::Redirect<'_>| {
            log.lock().expect("poisoned").push(Seen {
                from: format!("{}{}", redirect.from.origin(), redirect.from.target),
                to: format!("{}{}", redirect.to.origin(), redirect.to.target),
                status: redirect.status,
                method: redirect.method,
                hop: redirect.hop,
            });
            allow
        });
        (policy, seen)
    }

    async fn chain() -> (Origin, Origin) {
        let target = Origin::start(Arc::new(|_, _| (ok("landed"), false))).await;
        let end = target.url("/end");
        let start = Origin::start(Arc::new(move |head: &Head, port| match head.target.as_str() {
            "/start" => (status(302, &format!("location: http://127.0.0.1:{port}/middle\r\n")), false),
            _ => (status(307, &format!("location: {end}\r\n")), false),
        }))
        .await;
        (start, target)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_policy_sees_each_hop() {
        let (start, target) = chain().await;
        let (policy, seen) = recording(true);
        let client = plain(ClientConfig { max_redirects: 5, redirect_policy: Some(policy), ..ClientConfig::default() });

        assert_eq!(fetch(&client, Request::new(Method::GET, start.url("/start"))).await, (200, "landed".to_owned()));
        let seen = seen.lock().expect("poisoned").clone();
        assert_eq!(seen.len(), 2);
        assert_eq!((seen[0].status, seen[0].method, seen[0].hop), (302, Method::GET, 1));
        assert!(seen[0].from.ends_with("/start") && seen[0].to.ends_with("/middle"), "{:?}", seen[0]);
        assert_eq!((seen[1].status, seen[1].hop), (307, 2));
        assert!(seen[1].to.contains(&format!(":{}/end", target.port)), "{:?}", seen[1]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_policy_saying_no_returns_the_redirect() {
        let (start, target) = chain().await;
        let (policy, seen) = recording(false);
        let client = plain(ClientConfig { max_redirects: 5, redirect_policy: Some(policy), ..ClientConfig::default() });

        let response = within(client.send(Request::new(Method::GET, start.url("/start")))).await.expect("the request failed");
        assert_eq!(response.status_code, 302);
        assert!(response.headers.get("location").is_some_and(|location| location.ends_with("/middle")));
        assert_eq!(seen.lock().expect("poisoned").len(), 1);
        assert_eq!(start.seen().len(), 1, "a refused redirect is not followed");
        assert_eq!(target.accepted(), 0);
    }

    /// RFC 9110 §15.4: a user agent "MUST remove" or SHOULD avoid
    /// forwarding credentials and cookies to a different origin; the crate
    /// promises it whatever the policy says.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cross_origin_redirect_strips_authorization_and_cookie() {
        let (start, target) = chain().await;
        let (policy, _) = recording(true);
        let client = plain(ClientConfig { max_redirects: 5, redirect_policy: Some(policy), cookies: false, ..ClientConfig::default() });

        let request = Request::new(Method::GET, start.url("/start"))
            .with_header("authorization", "Bearer secret")
            .with_header("cookie", "session=1")
            .with_header("x-kept", "yes");
        assert_eq!(fetch(&client, request).await.0, 200);

        let middle = start.seen()[1].clone();
        assert_eq!(middle.header("authorization"), Some("Bearer secret"), "a same-origin hop keeps the request as sent");
        let landed = target.seen()[0].clone();
        assert!(landed.header("authorization").is_none(), "Authorization crossed origins");
        assert!(landed.header("cookie").is_none(), "Cookie crossed origins");
        assert_eq!(landed.header("x-kept"), Some("yes"), "other fields are kept");
        assert_eq!(landed.header("host"), Some(format!("127.0.0.1:{}", target.port).as_str()), "Host names the new origin");
    }

    /// RFC 9110 §10.1.1: "A client MUST NOT generate a 100-continue
    /// expectation in a request that does not include content." A redirect
    /// that turns a POST into a GET drops the content, so it drops the
    /// expectation with it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_that_drops_the_content_drops_100_continue() {
        let target = Origin::start(Arc::new(|_, _| (ok("got"), false))).await;
        let end = target.url("/end");
        let start = Origin::start(Arc::new(move |_, _| (status(303, &format!("location: {end}\r\n")), true))).await;
        let client = plain(ClientConfig { max_redirects: 1, ..ClientConfig::default() });

        let request = Request::new(Method::POST, start.url("/form")).with_header("expect", "100-continue").with_body("data");
        assert_eq!(fetch(&client, request).await, (200, "got".to_owned()));
        assert_eq!(start.seen()[0].header("expect"), Some("100-continue"), "the original request keeps its expectation");
        let landed = target.seen()[0].clone();
        assert_eq!(landed.method, "GET");
        assert!(landed.header("expect").is_none(), "Expect: 100-continue went out on a request without content");
    }

    /// RFC 9110 §15.4.4: a 303 is followed with GET (or HEAD), and the
    /// content and its fields are not resent.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_303_turns_a_post_into_a_get_without_content() {
        let target = Origin::start(Arc::new(|_, _| (ok("got"), false))).await;
        let end = target.url("/end");
        let start = Origin::start(Arc::new(move |_, _| (status(303, &format!("location: {end}\r\n")), false))).await;
        let (policy, seen) = recording(true);
        let client = plain(ClientConfig { max_redirects: 1, redirect_policy: Some(policy), ..ClientConfig::default() });

        let request = Request::new(Method::POST, start.url("/form")).with_header("content-type", "text/plain").with_body("data");
        assert_eq!(fetch(&client, request).await, (200, "got".to_owned()));
        assert_eq!(seen.lock().expect("poisoned")[0].method, Method::POST, "the policy sees the method that was redirected");
        let landed = target.seen()[0].clone();
        assert_eq!(landed.method, "GET");
        assert!(landed.body.is_empty());
        assert!(landed.header("content-type").is_none());
    }
}

// ------------------------------------------------------------ 14. SSE

mod server_sent_events {
    //! HTML §9.2.6, over a real `text/event-stream` response.

    use super::*;
    use soyokaze::BodyStream;
    use soyokaze::sse::{EventLimits, EventStream};

    #[derive(Clone)]
    struct Events;

    impl Handler for Events {
        async fn on_request(&self, _request: Request) -> Response {
            let (sender, stream) = BodyStream::channel(4, None);
            tokio::spawn(async move {
                // Split mid-line and mid-field, as a network may.
                for piece in [
                    ": a comment\nretry: 2500\nid: 7\nevent: tick\nda",
                    "ta: first\ndata:second\n\n",
                    "data: third\r\n\r",
                    "\nid\ndata: fourth\n\n",
                    "data: never dispatched",
                ] {
                    if sender.send(piece.as_bytes().to_vec()).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            Response::new(200).with_header("content-type", "text/event-stream").with_body(Body::Stream(stream))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn events_are_read_off_a_streamed_response() {
        for version in [Version::V1_1, Version::V2_0] {
            let handle =
                Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() }).serve(Events, &[Port::TCP(0)]).await.expect("no port");
            let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
            let url = format!("http://127.0.0.1:{}/events", handle.address().expect("no address").port());

            let mut response = within(client.send(Request::new(Method::GET, url))).await.expect("the request failed");
            assert_eq!(response.headers.get("content-type"), Some("text/event-stream"));

            let mut events = EventStream::new(EventLimits::default());
            let mut read = Vec::new();
            while let Some(event) = within(events.next_from(&mut response)).await.expect("the stream failed") {
                read.push((event.event, event.data, event.id.to_string()));
            }

            let expected = vec![
                // Two data lines are joined with LF; the field after a
                // colon loses one leading space only when there is one.
                ("tick".to_owned(), "first\nsecond".to_owned(), "7".to_owned()),
                // The type resets to "message"; the last event ID persists;
                // CRLF ends a line.
                ("message".to_owned(), "third".to_owned(), "7".to_owned()),
                // A bare `id` sets the last event ID to empty.
                ("message".to_owned(), "fourth".to_owned(), String::new()),
            ];
            assert_eq!(read, expected, "over {version}");
            assert_eq!(events.retry(), Some(2500), "retry sets the reconnection time");
            handle.close(Some(1.0)).await;
        }
    }
}

// ------------------------------------------------------------ 15. PSL

#[cfg(feature = "psl")]
mod public_suffixes {
    //! RFC 6265 §5.3 step 5: a cookie whose Domain is a public suffix is
    //! ignored unless the domain is the request host itself.

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_client_refuses_cookies_for_public_suffixes() {
        let origin = Origin::start(Arc::new(|head: &Head, _| {
            let cookies = match head.header("host").unwrap_or("") {
                host if host.starts_with("www.example.co.uk") => {
                    "set-cookie: wide=1; Domain=co.uk; Path=/\r\nset-cookie: narrow=1; Domain=example.co.uk; Path=/\r\n"
                }
                _ => "set-cookie: pages=1; Domain=github.io; Path=/\r\nset-cookie: mine=1; Path=/\r\n",
            };
            (format!("HTTP/1.1 200 OK\r\n{cookies}content-length: 0\r\n\r\n").into_bytes(), false)
        }))
        .await;
        let (resolver, _) = Pinned::new(&["www.example.co.uk", "user.github.io"]);
        let client = plain(ClientConfig { resolver, ..ClientConfig::default() });
        let port = origin.port;

        fetch(&client, Request::new(Method::GET, format!("http://www.example.co.uk:{port}/"))).await;
        fetch(&client, Request::new(Method::GET, format!("http://user.github.io:{port}/"))).await;

        let jar = client.jar.clone().expect("a default client keeps cookies");
        let cookie = |url: &str| jar.cookie(&URL::parse(url).expect("no URL"), Instant::now()).unwrap_or_default();

        assert_eq!(cookie(&format!("http://other.co.uk:{port}/")), "", "co.uk is a public suffix");
        let home = cookie(&format!("http://www.example.co.uk:{port}/"));
        assert!(!home.contains("wide=1"), "a cookie for a public suffix is ignored entirely: {home:?}");
        assert!(home.contains("narrow=1"), "a registrable domain is fine: {home:?}");

        assert_eq!(cookie(&format!("http://someone-else.github.io:{port}/")), "", "github.io is a public suffix (private section)");
        let mine = cookie(&format!("http://user.github.io:{port}/"));
        assert!(!mine.contains("pages=1") && mine.contains("mine=1"), "{mine:?}");
    }
}

// ------------------------------------- extension methods and content codings

#[cfg(feature = "tls")]
mod methods_and_codings {
    //! RFC 9110 §9.1: any token is a method, and the client sends one as
    //! written over every version. RFC 9110 §12.5.3 and §8.4: a user agent
    //! asks for the codings it can undo and undoes them, unless its
    //! connections are told to leave content codings alone
    //! (`Limits::content_codings`), in which case a response arrives exactly
    //! as it was sent.

    use super::mutual_tls::{Issued, issue};
    use super::*;
    use soyokaze::codecs::compression::Compression;
    use soyokaze::{Identity, ServerHandle};

    /// Answers with what arrived, in fields, and a gzip-coded body: the
    /// method, the `Accept-Encoding` asked for ("none" when absent) and the
    /// request body's length.
    struct Reflect;

    impl Handler for Reflect {
        async fn on_request(&self, mut request: Request) -> Response {
            let method = request.method.to_string();
            let accept = request.headers.get("accept-encoding").unwrap_or("none").to_owned();
            let length = request.bytes().await.map(|body| body.len()).unwrap_or(usize::MAX);
            let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");

            Response::new(200)
                .with_header("x-method", method)
                .with_header("x-accept-encoding", accept)
                .with_header("x-body-length", length.to_string())
                .with_header("content-encoding", "gzip")
                .with_body(coded)
        }
    }

    async fn server(port: Port, versions: Vec<Version>, certificate: &Issued) -> ServerHandle {
        let server = Server::new(ServerConfig {
            versions,
            identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key.clone())),
            ..ServerConfig::default()
        });
        server.serve(Reflect, &[port]).await.expect("the port did not open")
    }

    fn client(versions: Vec<Version>, certificate: &Issued, content_codings: bool) -> Client {
        let (resolver, _) = Pinned::new(&["localhost"]);
        let mut limits = soyokaze::ClientLimits { connection_timeout: 5.0, ..soyokaze::ClientLimits::default() };
        limits.message.content_codings = content_codings;
        Client::new(ClientConfig { versions, roots: Some(vec![certificate.der.clone()]), resolver, limits, request_timeout: 5.0, ..ClientConfig::default() })
    }

    async fn check(port: Port, versions: Vec<Version>) {
        let certificate = issue("localhost");
        let handle = server(port, versions.clone(), &certificate).await;
        let url = format!("https://localhost:{}/dav/", handle.address().expect("no address").port());
        let coded = Compression::Gzip.encode(b"hello").expect("the fixture did not encode");

        // An extension method, with content, crosses as written.
        let negotiating = client(versions.clone(), &certificate, true);
        let propfind: Method = "PROPFIND".parse().expect("PROPFIND is a token");
        let mut response = within(negotiating.fetch(propfind, &url).body("<propfind/>").into_future()).await.expect("PROPFIND was not answered");
        assert_eq!(response.version, versions[0]);
        assert_eq!(response.headers.get("x-method"), Some("PROPFIND"), "the method arrives exactly as sent");
        assert_eq!(response.headers.get("x-body-length"), Some("11"), "an extension method carries its content");

        // On by default: the codings this end decodes are asked for, and the
        // response is handed over decoded.
        assert_eq!(response.headers.get("x-accept-encoding"), Some(Compression::ACCEPTED));
        assert_eq!(response.headers.get("content-encoding"), None, "a decoded response names no coding");
        assert_eq!(&within(response.bytes()).await.expect("the body did not arrive")[..], b"hello");

        // Off: no Accept-Encoding is added and the response is handed over
        // as it was sent, Content-Encoding and coded body together.
        let raw = client(versions.clone(), &certificate, false);
        let mut response = within(raw.get(&url).into_future()).await.expect("the GET was not answered");
        assert_eq!(response.headers.get("x-accept-encoding"), Some("none"), "no Accept-Encoding goes out when the switch is off");
        assert_eq!(response.headers.get("content-encoding"), Some("gzip"));
        assert_eq!(within(response.bytes()).await.expect("the body did not arrive"), coded, "the body arrives coded");

        // Off, with the caller's own Accept-Encoding: it is sent as given,
        // and the response is still not decoded.
        let mut response = within(raw.get(&url).header("accept-encoding", "gzip").into_future()).await.expect("the GET was not answered");
        assert_eq!(response.headers.get("x-accept-encoding"), Some("gzip"), "the caller's Accept-Encoding is left alone");
        assert_eq!(response.headers.get("content-encoding"), Some("gzip"));
        assert_eq!(within(response.bytes()).await.expect("the body did not arrive"), coded, "the body arrives coded");

        handle.close(Some(1.0)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn over_http1() {
        check(Port::TCP(0), vec![Version::V1_1]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn over_http2() {
        check(Port::TCP(0), vec![Version::V2_0]).await;
    }

    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn over_http3() {
        check(Port::QUIC(0), vec![Version::V3_0]).await;
    }
}

// ------------------------------------------------------------ dead peers

mod unanswered {
    //! A connection whose peer has stopped answering: requests on it end in
    //! time, and it is not lent again and again.

    use super::informational::{answer, h2_client};
    use super::*;
    use bytes::BytesMut;
    use soyokaze::codecs::hpack::Encoder;
    use soyokaze::versions::h2::{Frame, PREFACE, Settings};

    /// What a [`fading`] server saw: connections taken, and connections the
    /// client closed.
    #[derive(Default)]
    struct Seen {
        accepted: AtomicUsize,
        closed: AtomicUsize,
    }

    /// An HTTP/2 server, cleartext, whose every connection answers its first
    /// `answered` requests and no other, as one whose host has gone or hangs
    /// does. It goes on acknowledging what HTTP/2 itself asks for.
    async fn fading(answered: usize) -> (u16, Arc<Seen>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let seen = Arc::new(Seen::default());
        let log = seen.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                log.accepted.fetch_add(1, Ordering::SeqCst);
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buffer = BytesMut::new();
                    let mut encoder = Encoder::new();
                    let mut out = BytesMut::new();
                    let (mut greeted, mut requests) = (false, 0);
                    // SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441 §3).
                    Frame::Settings { ack: false, params: vec![(0x08, 1)] }.encode_into(&mut out);

                    loop {
                        if !out.is_empty() && stream.write_all(&out.split()).await.is_err() {
                            return;
                        }
                        if stream.read_buf(&mut buffer).await.unwrap_or(0) == 0 {
                            log.closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        if !greeted && buffer.len() >= PREFACE.len() {
                            greeted = true;
                            let _ = buffer.split_to(PREFACE.len());
                        }
                        while greeted && let Ok(Some((frame, _))) = Frame::take(&mut buffer, Settings::MAXIMUM_FRAME_SIZE) {
                            match frame {
                                Ok(Frame::Settings { ack: false, .. }) => Frame::Settings { ack: true, params: Vec::new() }.encode_into(&mut out),
                                Ok(Frame::Headers { stream_id, .. }) => {
                                    requests += 1;
                                    if requests <= answered {
                                        answer(&mut encoder, stream_id.0, "ok").iter().for_each(|frame| frame.encode_into(&mut out));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                });
            }
        });

        (port, seen)
    }

    /// RFC 9113 §9.1 leaves a client free to open another connection to an
    /// origin; one whose peer let a request time out may never answer again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_a_request_timed_out_on_is_not_lent_again() {
        let (port, seen) = fading(1).await;
        let client = h2_client();
        let url = format!("http://127.0.0.1:{port}/");

        fetch(&client, Request::new(Method::GET, url.clone())).await;
        let late = within(client.get(&url).timeout(0.2).send()).await;
        assert!(matches!(late, Err(Error::Timeout(_))), "{late:?}");

        assert_eq!(fetch(&client, Request::new(Method::GET, url)).await.0, 200, "the next request must not wait on the silent connection");
        assert_eq!(seen.accepted.load(Ordering::SeqCst), 2);
    }

    /// The same, where the caller gave up by dropping the request: nobody
    /// tells the client why, but the connection has answered nothing for the
    /// idle timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_that_answers_nothing_for_the_idle_timeout_is_not_lent() {
        let (port, seen) = fading(1).await;
        let client = Client::new(ClientConfig {
            versions: vec![Version::V2_0],
            secure: false,
            pool: PoolLimits { idle_timeout: 1.0, ..PoolLimits::default() },
            ..ClientConfig::default()
        });
        let url = format!("http://127.0.0.1:{port}/");

        fetch(&client, Request::new(Method::GET, url.clone())).await;
        for _ in 0..6 {
            if tokio::time::timeout(Duration::from_millis(300), client.get(&url).send()).await.is_ok() {
                break;
            }
        }
        assert_eq!(seen.accepted.load(Ordering::SeqCst), 2, "requests given up on must not keep a silent connection in use");
    }

    /// Dropping a request leaves nothing behind: the connection is idle
    /// again, and is closed once it has been for the idle timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_request_does_not_keep_its_connection_open() {
        let (port, seen) = fading(1).await;
        let client = Client::new(ClientConfig {
            versions: vec![Version::V2_0],
            secure: false,
            pool: PoolLimits { idle_timeout: 0.3, ..PoolLimits::default() },
            ..ClientConfig::default()
        });
        let url = format!("http://127.0.0.1:{port}/");
        let origin = URL::parse(&url).expect("no URL").origin();

        fetch(&client, Request::new(Method::GET, url.clone())).await;
        for _ in 0..2 {
            assert!(within(client.get(&url).total_timeout(0.05).send()).await.is_err());
        }

        within(async {
            while seen.closed.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert_eq!((client.pool.idle(), client.pool.lent(&origin)), (0, 0));
    }

    /// Requests in flight outlast a connection's retirement (RFC 9113 §6.8:
    /// an orderly end lets the streams it has complete).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retired_connection_finishes_what_it_carries() {
        #[derive(Clone)]
        struct Paced;
        impl Handler for Paced {
            async fn on_request(&self, request: Request) -> Response {
                let wait = if request.target.as_str() == "/slow" { 1500 } else { 0 };
                tokio::time::sleep(Duration::from_millis(wait)).await;
                Response::new(200).with_body("done")
            }
        }
        let server = Server::new(ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() });
        let handle = server.serve(Paced, &[Port::TCP(0)]).await.expect("no port");
        let client = Arc::new(h2_client());
        let url = format!("http://127.0.0.1:{}", handle.address().expect("no address").port());

        fetch(&client, Request::new(Method::GET, format!("{url}/"))).await;
        let slow = tokio::spawn({
            let (client, url) = (client.clone(), format!("{url}/slow"));
            async move { fetch(&client, Request::new(Method::GET, url)).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let late = within(client.get(&format!("{url}/slow")).timeout(0.2).send()).await;
        assert!(matches!(late, Err(Error::Timeout(_))), "{late:?}");

        assert_eq!(within(slow).await.expect("the request panicked"), (200, "done".to_owned()));
        handle.close(Some(1.0)).await;
    }

    /// On another network, a pooled connection's path may be gone with no
    /// word to either end.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_changed_network_leaves_no_connection_to_reuse() {
        for version in [Version::V1_1, Version::V2_0] {
            let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
            let peers = Arc::new(Mutex::new(std::collections::HashSet::new()));
            let log = peers.clone();
            let handle = server
                .serve(
                    Answer::new(move |request| {
                        log.lock().expect("poisoned").insert(request.client);
                        Response::new(200)
                    }),
                    &[Port::TCP(0)],
                )
                .await
                .expect("no port");
            let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
            let url = format!("http://127.0.0.1:{}/", handle.address().expect("no address").port());

            fetch(&client, Request::new(Method::GET, url.clone())).await;
            client.network_changed();
            fetch(&client, Request::new(Method::GET, url)).await;
            assert_eq!(peers.lock().expect("poisoned").len(), 2, "{version}: the second request must dial");
            handle.close(Some(1.0)).await;
        }
    }

    /// RFC 8441 §4 and RFC 9298 §3.4 open both with an extended CONNECT; a
    /// server may allow it and never answer one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_handshake_nobody_answers_is_held_to_the_clients_timeouts() {
        let (port, _seen) = fading(0).await;
        for (request_timeout, total_timeout) in [(0.3, 0.0), (0.0, 0.3)] {
            let client = Client::new(ClientConfig { versions: vec![Version::V2_0], secure: false, request_timeout, total_timeout, ..ClientConfig::default() });

            let socket = within(client.websocket(&format!("ws://127.0.0.1:{port}/"))).await;
            assert!(matches!(socket, Err(Error::Timeout(_))), "{:?}", socket.err());
            let session = within(client.udp_proxy(&format!("http://127.0.0.1:{port}/{{target_host}}/{{target_port}}/"), "192.0.2.1", 53)).await;
            assert!(matches!(session, Err(Error::Timeout(_))), "{:?}", session.err());
        }
    }

    /// A client may be used from one runtime after another; the pool closes
    /// idle connections on each.
    #[test]
    fn idle_connections_are_closed_on_a_second_runtime_too() {
        let build = || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("no runtime");
        let servers = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("no runtime");
        let origin = servers.block_on(Origin::start(Arc::new(|_, _| (ok("x"), false))));
        let client = plain(ClientConfig { pool: PoolLimits { idle_timeout: 0.2, ..PoolLimits::default() }, ..ClientConfig::default() });

        build().block_on(fetch(&client, Request::new(Method::GET, origin.url("/"))));
        build().block_on(async {
            fetch(&client, Request::new(Method::GET, origin.url("/"))).await;
            within(async {
                while client.pool.idle() > 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        });
    }
}

// ------------------------------------------------------------ challenges

mod refused_credentials {
    //! RFC 9110 §15.5.2: when a 401 "contains the same challenge as the prior
    //! response, and the user agent has already attempted authentication at
    //! least once", the response is shown to the user.

    use super::*;
    use soyokaze::auth::Credentials;
    use soyokaze::helpers::md5::MD5;

    fn offered(origin: &Origin) -> Vec<Option<String>> {
        origin.seen().iter().map(|head| head.header("authorization").map(str::to_owned)).collect()
    }

    fn client(origin: &Origin) -> Client {
        plain(ClientConfig {
            credentials: HashMap::from([(origin.url("/"), Credentials::new("user", "pass"))]),
            basic_over_plaintext: true,
            ..ClientConfig::default()
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn basic_credentials_already_refused_are_not_sent_twice() {
        let origin = Origin::start(Arc::new(|_, _| (status(401, "www-authenticate: Basic realm=\"x\"\r\n"), false))).await;
        let client = client(&origin);

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 401);
        assert_eq!(offered(&origin).len(), 2, "the first challenge is answered");
        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 401);
        assert_eq!(offered(&origin).len(), 3, "what was sent unprompted and refused is not sent again");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_callers_own_authorization_is_left_alone() {
        let origin = Origin::start(Arc::new(|_, _| (status(401, "www-authenticate: Basic realm=\"x\"\r\n"), false))).await;

        assert_eq!(
            fetch(&client(&origin), Request::new(Method::POST, origin.url("/")).with_header("authorization", "Bearer mine").with_body("x")).await.0,
            401
        );
        assert_eq!(offered(&origin), vec![Some("Bearer mine".to_owned())]);
    }

    /// RFC 7616 §3.3: with `stale=true` "the client may wish to simply retry
    /// the request with a new encrypted response".
    #[tokio::test(flavor = "multi_thread")]
    async fn a_nonce_gone_stale_is_answered_with_the_new_one() {
        let origin = Origin::start(Arc::new(|head: &Head, _| match head.header("authorization") {
            Some(value) if value.contains("nonce=\"new\"") || !head.target.contains("later") => (ok("in"), false),
            Some(_) => (status(401, "www-authenticate: Digest realm=\"x\", qop=\"auth\", nonce=\"new\", stale=true\r\n"), false),
            None => (status(401, "www-authenticate: Digest realm=\"x\", qop=\"auth\", nonce=\"old\"\r\n"), false),
        }))
        .await;
        let client = client(&origin);

        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/"))).await.0, 200);
        assert_eq!(fetch(&client, Request::new(Method::GET, origin.url("/later"))).await.0, 200);
        assert_eq!(origin.seen().len(), 4);
    }

    fn parameter(value: &str, name: &str) -> String {
        let value = value.split_once(&format!("{name}=")).unwrap_or_else(|| panic!("no {name} in {value}")).1;
        value.trim_start_matches('"').split(['"', ',']).next().unwrap_or_default().to_owned()
    }

    fn md5(text: String) -> String {
        hex(&MD5::digest(text.as_bytes()))
    }

    /// RFC 7616 §3.4.2: with a `-sess` algorithm A1 "is calculated using the
    /// nonce value provided in the challenge from the server, and cnonce
    /// value from the request by the client following receipt of a
    /// WWW-Authenticate challenge", and is the "session key" of subsequent
    /// requests.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_digest_session_keeps_its_first_client_nonce() {
        let origin = Origin::start(Arc::new(|head: &Head, _| match head.header("authorization") {
            Some(_) => (ok("in"), false),
            None => (status(401, "www-authenticate: Digest realm=\"x\", qop=\"auth\", algorithm=MD5-sess, nonce=\"n\"\r\n"), false),
        }))
        .await;
        let client = client(&origin);
        for path in ["/a", "/b", "/c"] {
            assert_eq!(fetch(&client, Request::new(Method::GET, origin.url(path))).await.0, 200);
        }

        let answers: Vec<String> = offered(&origin).into_iter().flatten().collect();
        assert_eq!(answers.len(), 3);
        let session = md5(format!("{}:n:{}", md5("user:x:pass".to_owned()), parameter(&answers[0], "cnonce")));
        for (answer, path) in answers.iter().zip(["/a", "/b", "/c"]) {
            let expected = md5(format!("{session}:n:{}:{}:auth:{}", parameter(answer, "nc"), parameter(answer, "cnonce"), md5(format!("GET:{path}"))));
            assert_eq!(parameter(answer, " response"), expected, "{answer}");
        }
    }

    /// RFC 7616 §3.4.3 hashes the request's method, and RFC 8441 §4 makes
    /// that CONNECT for a WebSocket over HTTP/2.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_websocket_over_http_2_is_authorized_as_a_connect() {
        let seen: Arc<Mutex<Vec<(Method, String)>>> = Arc::default();
        let log = seen.clone();
        let server = Server::new(ServerConfig { versions: vec![Version::V2_0], ..ServerConfig::default() });
        let answer = Answer::new(move |request| {
            log.lock().expect("poisoned").push((request.method, request.headers.get("authorization").unwrap_or_default().to_owned()));
            Response::new(403)
        });
        let handle = server.serve(answer, &[Port::TCP(0)]).await.expect("no port");
        let port = handle.address().expect("no address").port();
        let client = Client::new(ClientConfig {
            versions: vec![Version::V2_0],
            secure: false,
            credentials: HashMap::from([(format!("http://127.0.0.1:{port}/"), Credentials::new("user", "pass"))]),
            ..ClientConfig::default()
        });

        let url = format!("ws://127.0.0.1:{port}/room");
        let challenge: soyokaze::Message = Response::new(401).with_header("www-authenticate", "Digest realm=\"x\", qop=\"auth\", nonce=\"n\"").into();
        assert!(client.challenged(&URL::parse(&url).expect("no URL"), &challenge).expect("the challenge failed"));
        assert!(within(client.websocket(&url)).await.is_err(), "the server refuses it");

        let (method, value) = seen.lock().expect("poisoned").first().cloned().expect("no handshake arrived");
        assert_eq!(method, Method::CONNECT);
        let expected = md5(format!(
            "{}:n:{}:{}:auth:{}",
            md5("user:x:pass".to_owned()),
            parameter(&value, "nc"),
            parameter(&value, "cnonce"),
            md5("CONNECT:/room".to_owned())
        ));
        assert_eq!(parameter(&value, " response"), expected, "{value}");
        handle.close(Some(1.0)).await;
    }
}

// ------------------------------------------------------------ dialling

mod dialling {
    //! Where a dial goes and what it trusts.

    use super::*;
    use soyokaze::proxy::Proxy;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_connection_goes_through_the_proxy_too() {
        let origin = Origin::start(Arc::new(|_, _| (ok("x"), false))).await;
        let proxy = super::proxies::ScriptedProxy::http("HTTP/1.1 200 OK\r\n\r\n").await;
        let client =
            plain(ClientConfig { proxy: Some(Proxy::parse(&format!("http://127.0.0.1:{}", proxy.port)).expect("not a URL")), ..ClientConfig::default() });

        let mut connection = within(client.connect("origin.test", Port::TCP(origin.port))).await.expect("no connection");
        let response = within(client.request(&mut connection, soyokaze::Message::request(Method::GET, "/", Version::V1_1))).await.expect("the request failed");
        assert_eq!(response.status_code, Some(200));
        assert_eq!(proxy.tunnels.lock().expect("poisoned").len(), 1, "the proxy must carry it");

        let around = within(client.connect("127.0.0.1", Port::QUIC(origin.port))).await;
        assert!(matches!(around, Err(Error::Invalid(_))), "QUIC could only go around the proxy: {:?}", around.err());
    }

    /// RFC 1928 §6: the reply says whether the proxy could reach the address
    /// it was given; a name with several has others to try.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_socks5_proxy_is_given_the_next_address_when_it_cannot_reach_one() {
        struct Dual;
        impl Resolver for Dual {
            fn resolve<'a>(
                &'a self,
                _host: &'a str,
                port: u16,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<SocketAddr>, Error>> + Send + 'a>> {
                Box::pin(async move { Ok(vec![SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)), SocketAddr::from(([127, 0, 0, 1], port))]) })
            }
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        let asked: Arc<Mutex<Vec<u8>>> = Arc::default();
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.expect("no greeting");
                stream.write_all(&[5, 0]).await.expect("no choice");
                let mut request = [0u8; 4];
                stream.read_exact(&mut request).await.expect("no request");
                let mut rest = vec![0u8; if request[3] == 4 { 18 } else { 6 }];
                stream.read_exact(&mut rest).await.expect("no address");
                log.lock().expect("poisoned").push(request[3]);

                // 0x03, network unreachable, for the IPv6 address.
                let code = if request[3] == 4 { 3 } else { 0 };
                stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await.expect("no reply");
                if code == 0 {
                    let _ = read_head(&mut stream, &mut Vec::new()).await;
                    stream.write_all(&ok("through")).await.expect("no response");
                }
            }
        });

        let client = plain(ClientConfig {
            resolver: Arc::new(Dual),
            proxy: Some(Proxy::parse(&format!("socks5://127.0.0.1:{port}")).expect("not a URL")),
            ..ClientConfig::default()
        });
        assert_eq!(fetch(&client, Request::new(Method::GET, "http://dual.test/")).await, (200, "through".to_owned()));
        assert_eq!(*asked.lock().expect("poisoned"), vec![4, 1], "ATYP 4 is IPv6 and 1 is IPv4 (RFC 1928 §5)");
    }

    /// `roots` names exactly what is trusted, so an empty list is nothing,
    /// not every public authority.
    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_list_of_roots_is_refused() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        for versions in [vec![Version::V1_1], vec![Version::V3_0]] {
            let client = Client::new(ClientConfig { roots: Some(Vec::new()), versions, ..ClientConfig::default() });
            let refused = within(client.send(Request::new(Method::GET, format!("https://127.0.0.1:{port}/")))).await;
            assert!(matches!(&refused, Err(Error::TLS(reason)) if reason.contains("empty")), "{refused:?}");
        }
    }

    /// RFC 6066 §3: a HostName is sent "without a trailing dot", and a
    /// certificate names the host without one.
    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fully_qualified_host_is_verified_without_its_root_dot() {
        let issued = super::mutual_tls::issue("localhost");
        for (version, port) in [(Version::V1_1, Port::TCP(0)), (Version::V3_0, Port::QUIC(0))] {
            let server = Server::new(ServerConfig {
                versions: vec![version],
                identity: Some(soyokaze::Identity::new(vec![issued.der.clone()], issued.key.clone())),
                ..ServerConfig::default()
            });
            let handle = server.serve(Answer::new(|_| Response::new(200)), &[port]).await.expect("no port");
            let (resolver, _) = Pinned::new(&["localhost."]);
            let client = Client::new(ClientConfig { roots: Some(vec![issued.der.clone()]), resolver, versions: vec![version], ..ClientConfig::default() });
            let url = format!("https://localhost.:{}/", handle.address().expect("no address").port());
            assert_eq!(fetch(&client, Request::new(Method::GET, url)).await.0, 200, "{version}");
            handle.close(Some(1.0)).await;
        }
    }

    /// RFC 7838 §6: a client that receives 421 from an alternative "MUST
    /// remove the corresponding entry", "MAY retry the request ... at the
    /// origin" whatever its method, and MUST ignore the 421's own `Alt-Svc`.
    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_misdirected_alternative_is_forgotten_and_the_origin_asked() {
        let issued = super::mutual_tls::issue("localhost");
        let server = Server::new(ServerConfig {
            versions: vec![Version::V3_0, Version::V1_1],
            identity: Some(soyokaze::Identity::new(vec![issued.der.clone()], issued.key.clone())),
            ..ServerConfig::default()
        });
        let quic = Arc::new(AtomicUsize::new(0));
        let seen: Arc<Mutex<Vec<Version>>> = Arc::default();
        let (port, log) = (quic.clone(), seen.clone());
        let answer = Answer::new(move |request| {
            let mut log = log.lock().expect("poisoned");
            log.push(request.version);
            // Advertised by the origin's first response, and by the 421.
            let advertised = log.len() == 1 || request.version == Version::V3_0;
            let response = Response::new(if request.version == Version::V3_0 { 421 } else { 200 });
            match advertised {
                true => response.with_header("alt-svc", format!("h3=\":{}\"; ma=60", port.load(Ordering::SeqCst))),
                false => response,
            }
        });
        let handle = server.serve(answer, &[Port::TCP(0), Port::QUIC(0)]).await.expect("no ports");
        quic.store(usize::from(handle.addresses()[1].port()), Ordering::SeqCst);

        let (resolver, _) = Pinned::new(&["localhost"]);
        let client = Client::new(ClientConfig {
            roots: Some(vec![issued.der.clone()]),
            resolver,
            versions: vec![Version::V3_0, Version::V1_1],
            connection_attempt_delay: 10.0,
            ..ClientConfig::default()
        });
        let url = format!("https://localhost:{}/", handle.addresses()[0].port());
        let parsed = URL::parse(&url).expect("no URL");

        assert_eq!(fetch(&client, Request::new(Method::GET, url.clone())).await.0, 200);
        assert!(client.alternative(&parsed).is_some());
        // The connection to the origin is let go of, so the next request
        // dials the alternative.
        client.pool.clear();

        assert_eq!(fetch(&client, Request::new(Method::POST, url).with_body("x")).await.0, 200, "the origin answers what the alternative would not");
        assert_eq!(*seen.lock().expect("poisoned"), vec![Version::V1_1, Version::V3_0, Version::V1_1]);
        assert!(client.alternative(&parsed).is_none());
        handle.close(Some(1.0)).await;
    }
}

// ------------------------------------------------------------ TLS closure

#[cfg(feature = "tls")]
mod tls_closure {
    //! RFC 9112 §9.8, on a TLS connection that ends without a closure alert.

    use super::*;

    /// A TLS server that answers one request per connection with `answer`
    /// and closes, after a closure alert when `alert` says so.
    async fn closing(answer: &'static [u8], alert: bool) -> (Client, String) {
        let issued = super::mutual_tls::issue("localhost");
        let acceptor = soyokaze::tls::TLSConfig::default()
            .server(&soyokaze::Identity::new(vec![issued.der.clone()], issued.key.clone()), &[Version::V1_1], None, None, None)
            .expect("no context");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("no listener");
        let port = listener.local_addr().expect("no address").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = tokio_boring::accept(&acceptor, stream).await.expect("the handshake failed");
                let _ = read_head(&mut stream, &mut Vec::new()).await;
                stream.write_all(answer).await.expect("no response");
                match alert {
                    true => stream.shutdown().await.expect("no alert"),
                    false => stream.get_mut().shutdown().await.expect("no end"),
                }
                // Closed with anything unread, the socket would reset instead.
                let _ = stream.get_mut().read_to_end(&mut Vec::new()).await;
            }
        });

        let (resolver, _) = Pinned::new(&["localhost"]);
        let client = Client::new(ClientConfig { roots: Some(vec![issued.der]), resolver, versions: vec![Version::V1_1], ..ClientConfig::default() });
        (client, format!("https://localhost:{port}/"))
    }

    /// "A response that has neither chunked transfer coding nor
    /// Content-Length is complete only if a valid closure alert has been
    /// received."
    #[tokio::test(flavor = "multi_thread")]
    async fn a_response_ended_by_the_close_needs_the_alert() {
        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\n\r\npart of it";

        let (client, url) = closing(ANSWER, true).await;
        assert_eq!(fetch(&client, Request::new(Method::GET, url)).await, (200, "part of it".to_owned()));

        let (client, url) = closing(ANSWER, false).await;
        let outcome = within(async {
            let mut response = client.get(&url).send().await?;
            response.text().await
        })
        .await;
        assert!(outcome.is_err(), "a cut-off response was taken as whole: {outcome:?}");
    }

    /// "A client SHOULD treat as completed all requests for which it has
    /// received either as much data as specified in the Content-Length
    /// header field or the terminal zero-length chunk"; and an idle
    /// connection that ends so is only dialled again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_response_with_its_own_end_does_not() {
        for answer in
            [&b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nwhole"[..], b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nwhole\r\n0\r\n\r\n"]
        {
            let (client, url) = closing(answer, false).await;
            for _ in 0..3 {
                assert_eq!(fetch(&client, Request::new(Method::GET, url.clone())).await, (200, "whole".to_owned()));
            }
        }
    }
}

/// RFC 9112 §9.6: a client closes "after reading the final response
/// message". Many servers take a client that closes its side sooner to be
/// gone, and cut off the body they were sending.
#[tokio::test]
async fn the_connection_stays_open_until_the_last_body_has_arrived() {
    for (fields, chunked, per_origin) in
        [("transfer-encoding: chunked\r\nconnection: close\r\n", true, 6), ("", false, 6), ("transfer-encoding: chunked\r\n", true, 0)]
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("no listener");
        let address = listener.local_addr().expect("no address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("no connection");
            let mut buffer = Vec::new();
            read_head(&mut stream, &mut buffer).await.expect("no request");
            let (first, last): (&[u8], &[u8]) = if chunked { (b"1\r\na\r\n", b"1\r\nb\r\n0\r\n\r\n") } else { (b"a", b"b") };
            stream.write_all(format!("HTTP/1.1 200 OK\r\n{fields}\r\n").as_bytes()).await.expect("no head");
            stream.write_all(first).await.expect("no body");
            // Nothing may come from the client, its end least of all.
            let mut octet = [0u8; 1];
            let early = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut octet)).await;
            stream.write_all(last).await.expect("no end");
            drop(stream);
            early.is_err()
        });

        let pool = PoolLimits { per_origin, ..PoolLimits::default() };
        let client = plain(ClientConfig { pool, ..ClientConfig::default() });
        let (status, body) = fetch(&client, Request::new(Method::GET, format!("http://{address}/"))).await;
        assert_eq!((status, body.as_str()), (200, "ab"));
        assert!(within(server).await.expect("the server failed"), "the client closed its side early: {fields:?}, pool {per_origin}");
    }
}

/// RFC 9112 §9.5: a client watches for a response while it sends a request
/// body, and what becomes of the rest of the body once one is there.
mod answered_while_sending {
    use super::*;
    use soyokaze::Connection;
    use soyokaze::types::BodyStream;

    async fn listening() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("no listener");
        let url = format!("http://{}/", listener.local_addr().expect("no address"));
        (listener, url)
    }

    async fn opened(listener: &tokio::net::TcpListener) -> (TcpStream, Vec<u8>) {
        let (mut stream, _) = listener.accept().await.expect("no connection");
        let mut buffer = Vec::new();
        read_head(&mut stream, &mut buffer).await.expect("no request");
        (stream, buffer)
    }

    fn posting(url: &str, body: Body) -> Request {
        Request::new(Method::POST, url).with_body(body)
    }

    /// Reads one chunk of a chunked body (RFC 9112 §7.1); `None` for the last.
    async fn chunk(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            line.extend(read_body(stream, buffer, 1).await?);
        }
        let size = usize::from_str_radix(std::str::from_utf8(&line).ok()?.trim(), 16).ok()?;
        let data = read_body(stream, buffer, size + 2).await?;
        (size > 0).then(|| data[..size].to_vec())
    }

    /// "If the client sees a response that indicates the server does not wish
    /// to receive the message body and is closing the connection, the client
    /// SHOULD immediately cease transmitting the body".
    #[tokio::test]
    async fn a_refusal_stops_a_body_that_would_never_end() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, mut buffer) = opened(&listener).await;
            assert!(chunk(&mut stream, &mut buffer).await.is_some());
            stream.write_all(b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig").await.expect("no answer");
            // What is under way may come, and then the client's end.
            let mut rest = Vec::new();
            within(stream.read_to_end(&mut rest)).await.expect("the client did not close");
        });

        let (sender, body) = BodyStream::channel(1, None);
        sender.send("first").await.expect("the body took nothing");
        let client = plain(ClientConfig::default());
        let (status, text) = fetch(&client, posting(&url, Body::Stream(body))).await;
        assert_eq!((status, text.as_str()), (413, "big"));
        within(async { while sender.send("more").await.is_ok() {} }).await;
        within(server).await.expect("the server failed");
    }

    /// A server that answers and closes without reading the rest resets the
    /// connection, and the write that meets the reset fails. What the server
    /// said is the outcome all the same, for a body held in memory too.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_is_heard_though_the_send_fails() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut stream, _) = opened(&listener).await;
                stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno").await.expect("no answer");
                stream.shutdown().await.expect("no end");
                // Long enough for the client to have read the answer; then the
                // unread body draws a reset.
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });

        let client = plain(ClientConfig::default());
        for run in 0..10 {
            let (status, text) = fetch(&client, posting(&url, Body::Data(vec![7; 16 << 20].into()))).await;
            assert_eq!((status, text.as_str()), (403, "no"), "run {run}");
        }
        within(server).await.expect("the server failed");
    }

    /// A server may answer as it reads, and each end may wait for the other
    /// in turn.
    #[tokio::test]
    async fn a_body_goes_on_while_the_response_to_it_is_read() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, mut buffer) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.expect("no head");
            while let Some(data) = chunk(&mut stream, &mut buffer).await {
                let echoed = [format!("{:x}\r\n", data.len()).as_bytes(), &data, b"\r\n"].concat();
                stream.write_all(&echoed).await.expect("no echo");
            }
            stream.write_all(b"0\r\n\r\n").await.expect("no end");

            // The exchange over, the connection carries the next.
            assert!(read_head(&mut stream, &mut buffer).await.is_some(), "the connection was not used again");
            stream.write_all(&ok("again")).await.expect("no answer");
        });

        let (sender, body) = BodyStream::channel(1, None);
        let client = plain(ClientConfig::default());
        let mut response = within(client.send(posting(&url, Body::Stream(body)))).await.expect("no response");
        for turn in ["one", "two", "three"] {
            sender.send(turn).await.expect("the body took nothing");
            let echoed = within(response.chunk()).await.expect("the response failed").expect("the response ended");
            assert_eq!(&echoed[..], turn.as_bytes());
        }
        drop(sender);
        assert!(within(response.chunk()).await.expect("the response failed").is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(fetch(&client, Request::new(Method::GET, url)).await, (200, "again".to_owned()));
        within(server).await.expect("the server failed");
    }

    /// A response that is whole before the body has gone out does not free the
    /// connection: a request sent on it would land in the middle of the body.
    #[tokio::test]
    async fn no_other_request_goes_out_in_the_middle_of_a_body() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut first, mut buffer) = opened(&listener).await;
            first.write_all(&ok("early")).await.expect("no answer");
            let (mut second, _) = opened(&listener).await;
            second.write_all(&ok("other")).await.expect("no answer");
            let mut body = Vec::new();
            while let Some(data) = chunk(&mut first, &mut buffer).await {
                body.extend(data);
            }
            body
        });

        let (sender, body) = BodyStream::channel(1, None);
        let client = plain(ClientConfig::default());
        assert_eq!(fetch(&client, posting(&url, Body::Stream(body))).await, (200, "early".to_owned()));
        sender.send("the whole ").await.expect("the body took nothing");
        assert_eq!(fetch(&client, Request::new(Method::GET, url)).await, (200, "other".to_owned()));
        sender.send("body").await.expect("the body took nothing");
        drop(sender);
        assert_eq!(within(server).await.expect("the server failed"), b"the whole body");
    }

    /// A body nobody reads any more is let go of once the server has closed,
    /// even while its source has nothing to give.
    #[tokio::test]
    async fn a_body_is_let_go_of_once_the_server_closes() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(&ok("done")).await.expect("no answer");
            stream.shutdown().await.expect("no end");
            let mut rest = Vec::new();
            let _ = within(stream.read_to_end(&mut rest)).await;
        });

        let (sender, body) = BodyStream::channel(1, None);
        let client = plain(ClientConfig::default());
        assert_eq!(fetch(&client, posting(&url, Body::Stream(body))).await, (200, "done".to_owned()));
        within(async {
            while sender.send("more").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await
            }
        })
        .await;
        within(server).await.expect("the server failed");
    }

    /// RFC 9110 §15.2: an interim response is of use when it comes, which may
    /// be long before the body has gone out.
    #[tokio::test]
    async fn an_interim_response_is_delivered_while_the_body_is_sent() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, mut buffer) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n").await.expect("no hint");
            while chunk(&mut stream, &mut buffer).await.is_some() {}
            stream.write_all(&ok("done")).await.expect("no answer");
        });

        let (sender, body) = BodyStream::channel(1, None);
        let (hinted, mut hint) = tokio::sync::mpsc::unbounded_channel();
        let mut request = posting(&url, Body::Stream(body));
        request.interim = Some(soyokaze::types::Interim::hook(move |response: Response| {
            let _ = hinted.send(response.status_code);
        }));
        let client = plain(ClientConfig::default());
        let (mut response, ()) = tokio::join!(async { within(client.send(request)).await.expect("no response") }, async {
            assert_eq!(within(hint.recv()).await, Some(103), "the hint waited for the body");
            drop(sender);
        });
        assert_eq!(response.informational.len(), 1);
        assert_eq!(within(response.text()).await.expect("no body"), "done");
        within(server).await.expect("the server failed");
    }

    /// The response is not owed until the request has gone out, so the
    /// deadlines on receiving it do not run while a slow body does.
    #[tokio::test]
    async fn a_slow_upload_does_not_spend_the_time_of_the_response() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, mut buffer) = opened(&listener).await;
            while chunk(&mut stream, &mut buffer).await.is_some() {}
            stream.write_all(&ok("done")).await.expect("no answer");
        });

        let message = soyokaze::Limits { read_timeout: 0.2, receive_timeout: 0.2, ..soyokaze::Limits::default() };
        let limits = soyokaze::ClientLimits { message, ..soyokaze::ClientLimits::default() };
        let client = plain(ClientConfig { limits, ..ClientConfig::default() });
        let (sender, body) = BodyStream::channel(1, None);
        let (answer, ()) = tokio::join!(fetch(&client, posting(&url, Body::Stream(body))), async {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                sender.send("slow").await.expect("the body was let go of");
            }
            drop(sender);
        });
        assert_eq!(answer, (200, "done".to_owned()));
        within(server).await.expect("the server failed");
    }

    /// A body whose source fails is never taken for a whole one, and the
    /// failure is the request's.
    #[tokio::test]
    async fn a_body_that_fails_fails_the_request() {
        let (listener, url) = listening().await;
        let (arrived, arrival) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, mut buffer) = opened(&listener).await;
            assert_eq!(chunk(&mut stream, &mut buffer).await.as_deref(), Some(&b"part"[..]));
            arrived.send(()).expect("the test is gone");
            let mut rest = Vec::new();
            let _ = within(stream.read_to_end(&mut rest)).await;
            [buffer, rest].concat()
        });

        let (sender, body) = BodyStream::channel(1, None);
        let client = plain(ClientConfig::default());
        let (failed, ()) = tokio::join!(within(client.send(posting(&url, Body::Stream(body)))), async {
            sender.send("part").await.expect("the body took nothing");
            within(arrival).await.expect("the part did not arrive");
            sender.abort("the source broke");
        });
        assert!(failed.is_err());
        assert!(!within(server).await.expect("the server failed").ends_with(b"0\r\n\r\n"), "RFC 9112 §8: the cut body was ended as if whole");
    }

    fn hasty() -> ClientConfig {
        let message = soyokaze::Limits { read_timeout: 0.2, receive_timeout: 0.2, ..soyokaze::Limits::default() };
        ClientConfig { limits: soyokaze::ClientLimits { message, ..soyokaze::ClientLimits::default() }, ..ClientConfig::default() }
    }

    /// A server may send its head, read the whole upload, and only then go
    /// on: it is not late while it waits for this end. Once the upload is
    /// over, it has as long as any server, and no longer.
    #[tokio::test]
    async fn a_response_begun_early_waits_for_the_upload() {
        for (fields, answer, whole) in [
            ("Transfer-Encoding: chunked", &b"4\r\ndone\r\n0\r\n\r\n"[..], true),
            ("Content-Length: 4", b"done", true),
            ("Transfer-Encoding: chunked", b"", false),
            ("Content-Length: 4", b"", false),
        ] {
            let (listener, url) = listening().await;
            let server = tokio::spawn(async move {
                let (mut stream, mut buffer) = opened(&listener).await;
                stream.write_all(format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\n").as_bytes()).await.expect("no head");
                let mut chunks = 0;
                while chunk(&mut stream, &mut buffer).await.is_some() {
                    chunks += 1;
                }
                assert_eq!(chunks, 3, "the upload was cut");
                stream.write_all(answer).await.expect("no body");
                let _ = stream.read(&mut [0; 1]).await;
            });

            let (sender, body) = BodyStream::channel(1, None);
            let client = plain(hasty());
            let asking = async {
                let mut response = within(client.send(posting(&url, Body::Stream(body)))).await.expect("no response");
                within(response.text()).await
            };
            let (text, ()) = tokio::join!(asking, async {
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    sender.send("slow").await.expect("the body was let go of");
                }
                drop(sender);
            });
            match whole {
                true => assert_eq!(text.expect(fields), "done"),
                false => assert!(matches!(text, Err(Error::Timeout(_))), "{fields}: {text:?}"),
            }
            drop(client);
            within(server).await.expect("the server failed");
        }
    }

    async fn connected(url: &str) -> soyokaze::AnyConnection {
        let client = plain(ClientConfig::default());
        within(client.open(&URL::parse(url).expect("a URL"))).await.expect("no connection")
    }

    fn streaming(url: &str) -> (soyokaze::types::BodySender, soyokaze::Message) {
        let (sender, body) = BodyStream::channel(1, None);
        let mut request = soyokaze::Message::request(Method::POST, "/", Version::V1_1);
        request.headers.append("host", url.trim_start_matches("http://").trim_end_matches('/'));
        request.body = Some(Body::Stream(body));
        (sender, request)
    }

    /// Waiting for the rest of a body to go out may be given up and taken up
    /// again, and closing stops the body whichever was last.
    #[tokio::test]
    async fn a_settle_given_up_loses_nothing() {
        for close in [false, true] {
            let (listener, url) = listening().await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = opened(&listener).await;
                stream.write_all(&ok("early")).await.expect("no answer");
                let mut rest = Vec::new();
                within(stream.read_to_end(&mut rest)).await.expect("no end");
                rest
            });

            let mut connection = connected(&url).await;
            let (sender, request) = streaming(&url);
            within(connection.request(request, 8)).await.expect("no response");
            for _ in 0..2 {
                assert!(tokio::time::timeout(Duration::from_millis(50), connection.settle()).await.is_err(), "the body is still open");
                assert!(connection.uploading() && !connection.reusable());
            }

            if close {
                within(connection.close()).await;
                within(async { while sender.send("more").await.is_ok() {} }).await;
            } else {
                sender.send("rest").await.expect("the body was let go of");
                drop(sender);
                within(connection.settle()).await.expect("the body did not go out");
                assert!(connection.reusable());
                within(connection.close()).await;
            }
            let rest = within(server).await.expect("the server failed");
            assert_eq!(rest.ends_with(b"rest\r\n0\r\n\r\n"), !close);
        }
    }

    /// A request dropped part way leaves a connection that can still be closed
    /// as RFC 9112 §9.6 and §9.8 ask, its writing side first.
    #[tokio::test]
    async fn a_connection_closes_properly_after_a_request_dropped_part_way() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            within(stream.read_to_end(&mut Vec::new())).await.expect("no end");
        });
        let mut connection = connected(&url).await;
        let (sender, request) = streaming(&url);
        sender.send("part").await.expect("the body took nothing");
        assert!(tokio::time::timeout(Duration::from_millis(100), connection.request(request, 8)).await.is_err());
        assert!(!connection.reusable());
        within(connection.close()).await;
        within(server).await.expect("the writing side stayed open");
        drop(connection);
    }

    /// The response does not show that the request did not go out whole, so
    /// waiting for the rest of it says so.
    #[tokio::test]
    async fn an_upload_that_fails_after_the_response_is_reported() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(&ok("early")).await.expect("no answer");
        });
        let mut connection = connected(&url).await;
        let (sender, request) = streaming(&url);
        let response = within(connection.request(request, 8)).await.expect("no response");
        assert_eq!(response.status_code, Some(200));
        within(server).await.expect("the server failed");
        assert!(within(connection.settle()).await.is_err());
        assert!(!connection.reusable());
        drop(sender);
    }

    /// RFC 9112 §6: what a tunnel carries may not begin inside the body the
    /// request declared.
    #[tokio::test]
    async fn a_connection_with_half_a_body_on_it_is_not_handed_over() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.expect("no answer");
            let _ = within(stream.read_to_end(&mut Vec::new())).await;
        });
        let mut connection = connected(&url).await;
        let (_sender, mut request) = streaming(&url);
        request.method = Some(Method::CONNECT);
        request.target = Some("a.test:443".into());
        request.headers.set("host", "a.test:443");
        let mut response = within(connection.request(request, 8)).await.expect("no response");
        let _ = within(connection.settle()).await;
        assert!(matches!(connection.into_transport(&mut response), Err(Error::Protocol(_))));
        within(server).await.expect("the server failed");
    }

    /// RFC 9112 §8: a request that cannot be finished is cut short by closing
    /// the connection, so that the server does not wait for the rest; and the
    /// response to it, which the server may never go on with, does not keep
    /// its reader waiting, whatever the timeouts are.
    #[tokio::test]
    async fn a_body_that_fails_after_the_head_of_the_response_ends_both() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.expect("no head");
            let mut body = Vec::new();
            within(stream.read_to_end(&mut body)).await.expect("no end");
            assert!(!body.ends_with(b"0\r\n\r\n"), "the cut body was ended as if whole");
            // Never answered any further, nor closed.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let mut config = hasty();
        config.limits.message.read_timeout = 0.0;
        config.limits.message.receive_timeout = 0.0;
        let client = plain(config);
        let (sender, body) = BodyStream::channel(1, None);
        sender.send("part").await.expect("the body took nothing");
        let mut response = within(client.send(posting(&url, Body::Stream(body)))).await.expect("no response");
        sender.abort("the disk is gone");
        let failed = tokio::time::timeout(Duration::from_secs(5), response.text()).await.expect("the response kept waiting");
        let error = failed.expect_err("half an exchange was taken for a whole one").to_string();
        assert!(error.contains("the disk is gone"), "{error}");
        server.abort();
    }

    /// RFC 9112 §9.5 has a client not discard an answer because its request
    /// broke off: what the server had sent by then is still handed over.
    #[tokio::test]
    async fn a_response_already_on_its_way_survives_a_body_that_fails() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nall\r\n").await.expect("no head");
            within(stream.read_to_end(&mut Vec::new())).await.expect("no end");
            stream.write_all(b"3\r\n of\r\n3\r\n it\r\n0\r\n\r\n").await.expect("no rest");
        });
        let client = plain(ClientConfig::default());
        let (sender, body) = BodyStream::channel(1, None);
        let mut response = within(client.send(posting(&url, Body::Stream(body)))).await.expect("no response");
        sender.abort("the disk is gone");
        assert_eq!(within(response.text()).await.expect("the response was discarded"), "all of it");
        within(server).await.expect("the server failed");
    }

    /// The same reason is given when the server closes on seeing the request
    /// cut short, as most do: "connection closed" would blame the server.
    #[tokio::test]
    async fn a_body_that_fails_is_the_reason_though_the_server_closes() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.expect("no head");
            within(stream.read_to_end(&mut Vec::new())).await.expect("no end");
        });
        let client = plain(ClientConfig::default());
        let (sender, body) = BodyStream::channel(1, None);
        let mut response = within(client.send(posting(&url, Body::Stream(body)))).await.expect("no response");
        sender.abort("the disk is gone");
        let error = within(response.text()).await.expect_err("half an exchange was taken for a whole one").to_string();
        assert!(error.contains("the disk is gone"), "{error}");
        within(server).await.expect("the server failed");
    }

    /// A server that answers without reading the body owes nothing to it: its
    /// answer, pauses and all, outlasts the upload that it left to time out.
    #[tokio::test]
    async fn a_slow_answer_outlasts_an_upload_nobody_reads() {
        let (listener, url) = listening().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = opened(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.expect("no head");
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                stream.write_all(b"5\r\nevent\r\n").await.expect("the client went away");
            }
            stream.write_all(b"0\r\n\r\n").await.expect("the client went away");
            // Held open: closing with the upload unread would reset it.
            stream
        });
        let mut config = ClientConfig::default();
        config.limits.message.write_timeout = 0.3;
        let client = plain(config);
        let mut response = within(client.send(posting(&url, Body::Data(vec![7; 32 << 20].into())))).await.expect("no response");
        assert_eq!(within(response.text()).await.expect("the answer was cut"), "eventevent");
        within(server).await.expect("the server failed");
    }
}
