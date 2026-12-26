//! Opening a tunnel for a named protocol, in every version.
//!
//! A protocol that takes an exchange over — WebSocket, `connect-udp` — asks
//! for it one way over HTTP/1.1 and another above it: a `GET` with
//! `Connection: Upgrade` and `Upgrade: <protocol>`, answered with `101
//! Switching Protocols` (RFC 9110 §7.8), or an extended `CONNECT` naming the
//! protocol in `:protocol` (RFC 8441 for HTTP/2, RFC 9220 for HTTP/3),
//! answered with a `2xx`. [`Tunnel`] builds and checks both forms for any
//! protocol, and [`AnyConnection::open_tunnel`] and
//! [`AnyConnection::accept_tunnel`] run the exchange and hand back the byte
//! stream underneath.
//!
//! What runs over the tunnel is the caller's business: [`crate::websocket`]
//! keeps its own handshake, which adds a nonce to these, and
//! [`crate::connectudp`] builds on this one.

use crate::errors::Error;
use crate::helpers::sync::Timeout;
use crate::types::{Headers, Message, Method, Version};
use crate::versions::common::Buffer;
use crate::versions::connection::{AnyConnection, Connection, Transport};

/// The requests and responses that open a tunnel; see the module.
pub struct Tunnel;

impl Tunnel {
    /// The request that asks to open a tunnel for `protocol` at `target`.
    ///
    /// The `:scheme` the request is framed with over HTTP/2 and HTTP/3
    /// follows [`Message::security`], which the caller stamps from the
    /// connection it goes out over.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when `protocol` is not a token, and
    /// [`Error::Version`] for HTTP/1.0, which has no upgrade.
    pub fn request(protocol: &str, authority: &str, target: &str, version: Version) -> Result<Message, Error> {
        if !crate::versions::h1::Octets::is_token(protocol) {
            return Err(Error::Invalid(format!("{protocol:?} is not a protocol token")));
        }

        let mut headers = Headers::new();
        headers.append("host", authority);

        let method = match version {
            Version::V1_1 => {
                headers.append("connection", "Upgrade");
                headers.append("upgrade", protocol);
                Method::GET
            }
            Version::V2_0 | Version::V3_0 => {
                headers.append(":protocol", protocol);
                Method::CONNECT
            }
            Version::V1_0 => return Err(Error::Version("HTTP/1.0 has no protocol upgrade".into())),
        };

        let mut request = Message::request(method, target, version);
        request.headers = headers;
        Ok(request)
    }

    /// The protocol `request` asks to open a tunnel for, if it asks for one:
    /// the `:protocol` of an extended `CONNECT` over HTTP/2 and HTTP/3, or
    /// the one protocol `Upgrade` names on an HTTP/1.1 `GET` whose
    /// `Connection` carries `upgrade`.
    ///
    /// An HTTP/1.1 request offering several protocols in `Upgrade` names
    /// none here: the server would have to pick, and every protocol this
    /// crate tunnels is asked for alone.
    pub fn requested(request: &Message) -> Option<&str> {
        Self::requested_by(request.version, request.method, &request.headers)
    }

    /// [`Tunnel::requested`], from a request's version, method and fields.
    pub fn requested_by(version: Version, method: Option<Method>, headers: &Headers) -> Option<&str> {
        match version {
            Version::V2_0 | Version::V3_0 if method == Some(Method::CONNECT) => headers.get(":protocol"),
            Version::V1_1 if method == Some(Method::GET) && Self::token_present(headers, "connection", "upgrade") => {
                let mut values = headers.get_all("upgrade");
                match (values.next(), values.next()) {
                    (Some(value), None) if !value.contains(',') => Some(value.trim_matches([' ', '\t'])),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The answer that accepts `request`'s tunnel: `101 Switching Protocols`
    /// confirming the upgrade over HTTP/1.1, `200 OK` above it, on the
    /// request's stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `request` asks for no tunnel.
    pub fn response(request: &Message) -> Result<Message, Error> {
        let protocol = Self::requested(request).ok_or_else(|| Error::Protocol("the request asks for no tunnel".into()))?;

        let mut response = match request.version {
            Version::V1_1 => {
                let mut response = Message::response(101, request.version);
                response.headers = Headers::new();
                response.headers.append("connection", "Upgrade");
                response.headers.append("upgrade", protocol);
                response
            }
            version => {
                let mut response = Message::response(200, version);
                response.headers = Headers::new();
                response
            }
        };

        response.stream_id = request.stream_id;
        Ok(response)
    }

    /// Checks the answer to a request for a tunnel to `protocol`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for anything but `101` confirming
    /// `protocol` over HTTP/1.x, or a `2xx` above it.
    pub fn verify_response(response: &Message, protocol: &str) -> Result<(), Error> {
        match response.version {
            Version::V1_0 | Version::V1_1 => {
                if response.status_code != Some(101) {
                    return Err(Error::Protocol(format!("the server answered {:?} rather than 101", response.status_code)));
                }
                if !Self::token_present(&response.headers, "upgrade", protocol) || !Self::token_present(&response.headers, "connection", "upgrade") {
                    return Err(Error::Protocol("the response does not confirm the upgrade".into()));
                }
                Ok(())
            }
            Version::V2_0 | Version::V3_0 => match response.status_code {
                Some(200..=299) => Ok(()),
                status_code => Err(Error::Protocol(format!("the server answered {status_code:?} rather than 2xx"))),
            },
        }
    }

    /// Whether the comma-separated field `name` carries `token`, compared
    /// without regard to case, as `Connection` and `Upgrade` are (RFC 9110
    /// §7.6.1, §7.8).
    pub fn token_present(headers: &Headers, name: &str, token: &str) -> bool {
        headers.get_all(name).flat_map(|value| value.split(',')).any(|value| value.trim_matches([' ', '\t']).eq_ignore_ascii_case(token))
    }
}

impl AnyConnection {
    /// Sends a request that asks for another protocol to take the exchange
    /// over, and returns the answer: the first response that is not interim,
    /// or the `101 (Switching Protocols)` that accepts it.
    ///
    /// What [`AnyConnection::request`] is to an ordinary request, where a
    /// `101` answers nothing. Interim responses are read past (RFC 9110
    /// §15.2), up to [`Message::MAX_INFORMATIONAL`] of them over HTTP/1.x,
    /// and handed back and posted as they are there. The answer has the
    /// connection's `receive_timeout` in all to arrive.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Timeout`] past the deadline, [`Error::Limit`] for
    /// too many interim responses, and otherwise as [`Connection::send`] and
    /// [`Connection::receive`].
    pub async fn request_switch(&mut self, request: Message) -> Result<Message, Error> {
        let timeout = match self {
            Self::H1(connection) => connection.limits().receive_timeout,
            Self::H2(connection) => connection.limits().receive_timeout,
            #[cfg(feature = "http3")]
            Self::H3(connection) => connection.limits().receive_timeout,
        };

        if !matches!(self, Self::H1(_)) {
            let answering = std::pin::pin!(self.request(request, 0));
            return Timeout::within(timeout, answering).await?;
        }

        let delivery = request.interim.clone();
        self.send(request).await?;

        let answering = std::pin::pin!(async {
            let mut informational = Vec::new();

            loop {
                let mut response = self.receive().await?;

                if !response.is_informational() || response.status_code == Some(101) {
                    response.informational = informational;
                    return Ok(response);
                }

                if informational.len() == Message::MAX_INFORMATIONAL {
                    return Err(Error::Limit(format!("the server sent more than {} interim responses without a final one", Message::MAX_INFORMATIONAL)));
                }
                if let Some(delivery) = &delivery {
                    delivery.post_message(&response);
                }
                informational.push(response);
            }
        });
        Timeout::within(timeout, answering).await?
    }

    /// Sends `request`, built with [`Tunnel::request`], and takes the
    /// connection over once the server accepts.
    ///
    /// Over HTTP/2 and HTTP/3 this first waits up to `within` seconds for
    /// the server to allow extended `CONNECT`, as RFC 8441 §3 and RFC 9220
    /// §3 require. Hands back the byte stream, the octets HTTP/1.1 had read
    /// past the response, and the response itself.
    ///
    /// The connection is consumed, as [`AnyConnection::into_transport`]
    /// says; take a [`AnyConnection::share`] first to go on using an HTTP/2
    /// or HTTP/3 connection for other requests.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `request` asks for no tunnel, or the
    /// answer does not accept it, and otherwise as
    /// [`AnyConnection::extended_connect`], [`AnyConnection::request_switch`]
    /// and [`AnyConnection::into_transport`].
    pub async fn open_tunnel(self, mut request: Message, within: f64) -> Result<(Box<dyn Transport>, Option<Buffer>, Message), Error> {
        request.version = self.version();
        let protocol = Tunnel::requested(&request).ok_or_else(|| Error::Protocol("the request asks for no tunnel".into()))?.to_owned();

        let mut connection = self;
        request.security = connection.security();

        let mut response = match connection.version() {
            Version::V1_1 => connection.request_switch(request).await?,
            Version::V2_0 | Version::V3_0 => {
                connection.extended_connect(within).await?;
                connection.request_switch(request).await?
            }
            Version::V1_0 => return Err(Error::Version("HTTP/1.0 has no protocol upgrade".into())),
        };

        Tunnel::verify_response(&response, &protocol)?;

        let (transport, buffered) = connection.into_transport(&mut response)?;
        Ok((transport, buffered, response))
    }

    /// Sends `response`, which must accept the tunnel `request` asks for
    /// (see [`Tunnel::response`]), and takes the connection over.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when `request` asks for no tunnel, and
    /// otherwise as [`AnyConnection::finish_request`], [`Connection::send`]
    /// and [`AnyConnection::into_transport`].
    pub async fn accept_tunnel(self, request: &mut Message, response: Message) -> Result<(Box<dyn Transport>, Option<Buffer>), Error> {
        if Tunnel::requested(request).is_none() {
            return Err(Error::Protocol("the request asks for no tunnel".into()));
        }

        let mut connection = self;
        let mut response = response;
        response.version = connection.version();
        response.stream_id = request.stream_id;
        connection.finish_request(request).await?;
        connection.send(response).await?;
        connection.into_transport(request)
    }
}
