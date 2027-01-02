//! Why a transfer failed, as curl's exit codes and messages say it.

use soyokaze::Error;

/// A curl error code (`CURLcode`) with its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The exit status.
    pub code: u8,
    /// The message after `soyocurl: (N) `.
    pub message: String,
}

impl Failure {
    /// `CURLE_UNSUPPORTED_PROTOCOL`.
    pub const UNSUPPORTED_PROTOCOL: u8 = 1;
    /// `CURLE_FAILED_INIT`.
    pub const FAILED_INIT: u8 = 2;
    /// `CURLE_URL_MALFORMAT`.
    pub const URL_MALFORMAT: u8 = 3;
    /// `CURLE_NOT_BUILT_IN`.
    pub const NOT_BUILT_IN: u8 = 4;
    /// `CURLE_COULDNT_RESOLVE_PROXY`.
    pub const COULDNT_RESOLVE_PROXY: u8 = 5;
    /// `CURLE_COULDNT_RESOLVE_HOST`.
    pub const COULDNT_RESOLVE_HOST: u8 = 6;
    /// `CURLE_COULDNT_CONNECT`.
    pub const COULDNT_CONNECT: u8 = 7;
    /// `CURLE_WEIRD_SERVER_REPLY`.
    pub const WEIRD_SERVER_REPLY: u8 = 8;
    /// `CURLE_HTTP2`.
    pub const HTTP2: u8 = 16;
    /// `CURLE_PARTIAL_FILE`.
    pub const PARTIAL_FILE: u8 = 18;
    /// `CURLE_HTTP_RETURNED_ERROR`.
    pub const HTTP_RETURNED_ERROR: u8 = 22;
    /// `CURLE_WRITE_ERROR`.
    pub const WRITE_ERROR: u8 = 23;
    /// `CURLE_READ_ERROR`.
    pub const READ_ERROR: u8 = 26;
    /// `CURLE_OPERATION_TIMEDOUT`.
    pub const OPERATION_TIMEDOUT: u8 = 28;
    /// `CURLE_RANGE_ERROR`.
    pub const RANGE_ERROR: u8 = 33;
    /// `CURLE_SSL_CONNECT_ERROR`.
    pub const SSL_CONNECT_ERROR: u8 = 35;
    /// `CURLE_BAD_DOWNLOAD_RESUME`.
    pub const BAD_DOWNLOAD_RESUME: u8 = 36;
    /// `CURLE_FILE_COULDNT_READ_FILE`.
    pub const FILE_COULDNT_READ_FILE: u8 = 37;
    /// `CURLE_BAD_FUNCTION_ARGUMENT`.
    pub const BAD_FUNCTION_ARGUMENT: u8 = 43;
    /// `CURLE_INTERFACE_FAILED`.
    pub const INTERFACE_FAILED: u8 = 45;
    /// `CURLE_TOO_MANY_REDIRECTS`.
    pub const TOO_MANY_REDIRECTS: u8 = 47;
    /// `CURLE_SETOPT_OPTION_SYNTAX`.
    pub const SETOPT_OPTION_SYNTAX: u8 = 49;
    /// `CURLE_GOT_NOTHING`.
    pub const GOT_NOTHING: u8 = 52;
    /// `CURLE_SSL_ENGINE_NOTFOUND`.
    pub const SSL_ENGINE_NOTFOUND: u8 = 53;
    /// `CURLE_SEND_ERROR`.
    pub const SEND_ERROR: u8 = 55;
    /// `CURLE_RECV_ERROR`.
    pub const RECV_ERROR: u8 = 56;
    /// `CURLE_SSL_CERTPROBLEM`.
    pub const SSL_CERTPROBLEM: u8 = 58;
    /// `CURLE_SSL_CIPHER`.
    pub const SSL_CIPHER: u8 = 59;
    /// `CURLE_PEER_FAILED_VERIFICATION`.
    pub const PEER_FAILED_VERIFICATION: u8 = 60;
    /// `CURLE_BAD_CONTENT_ENCODING`.
    pub const BAD_CONTENT_ENCODING: u8 = 61;
    /// `CURLE_FILESIZE_EXCEEDED`.
    pub const FILESIZE_EXCEEDED: u8 = 63;
    /// `CURLE_SEND_FAIL_REWIND`.
    pub const SEND_FAIL_REWIND: u8 = 65;
    /// `CURLE_LOGIN_DENIED`.
    pub const LOGIN_DENIED: u8 = 67;
    /// `CURLE_SSL_CACERT_BADFILE`.
    pub const SSL_CACERT_BADFILE: u8 = 77;
    /// `CURLE_SSL_INVALIDCERTSTATUS`.
    pub const SSL_INVALIDCERTSTATUS: u8 = 91;
    /// `CURLE_HTTP2_STREAM`.
    pub const HTTP2_STREAM: u8 = 92;
    /// `CURLE_PROXY`.
    pub const PROXY: u8 = 97;
    /// `CURLE_HTTP3`.
    pub const HTTP3: u8 = 95;
    /// `CURLE_QUIC_CONNECT_ERROR`.
    pub const QUIC_CONNECT_ERROR: u8 = 96;
    /// `CURLE_SSL_PINNEDPUBKEYNOTMATCH`.
    pub const SSL_PINNEDPUBKEYNOTMATCH: u8 = 90;
    /// `CURLE_ABORTED_BY_CALLBACK`, used for an interrupt.
    pub const ABORTED_BY_CALLBACK: u8 = 42;

    /// A failure with `code` and `message`.
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Failure { code, message: message.into() }
    }

    /// The failure for a library error that happened while doing `stage`.
    pub fn from_error(error: &Error, stage: Stage) -> Self {
        match error {
            Error::Timeout(message) => Failure::new(Failure::OPERATION_TIMEDOUT, format!("Operation timed out: {}", message)),
            Error::TLS(message) => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("certificate verify")
                    || lower.contains("verify failed")
                    || lower.contains("verification failed")
                    || lower.contains("certificate_verify_failed")
                    || lower.contains("self-signed")
                    || lower.contains("unable to get local issuer")
                    || lower.contains("hostname mismatch")
                {
                    Failure::new(Failure::PEER_FAILED_VERIFICATION, format!("SSL certificate problem: {}", message))
                } else if lower.contains("pinned") {
                    Failure::new(Failure::SSL_PINNEDPUBKEYNOTMATCH, format!("SSL: public key does not match pinned public key: {}", message))
                } else {
                    Failure::new(Failure::SSL_CONNECT_ERROR, format!("TLS connect error: {}", message))
                }
            }
            Error::Version(message) => Failure::new(Failure::UNSUPPORTED_PROTOCOL, message.clone()),
            Error::Invalid(message) => Failure::new(Failure::FAILED_INIT, message.clone()),
            Error::Limit(message) => match stage {
                Stage::Receive => Failure::new(Failure::RECV_ERROR, format!("Failure when receiving data from the peer: {}", message)),
                _ => Failure::new(Failure::WEIRD_SERVER_REPLY, message.clone()),
            },
            // The library has no variant of its own for a body that cannot
            // be decoded; this is how `CodingError` begins.
            Error::Protocol(message) if message.contains("content coding failed") => {
                Failure::new(Failure::BAD_CONTENT_ENCODING, format!("Error while processing content unencoding: {}", message))
            }
            Error::Stream { reason, .. } if reason.contains("content coding failed") => {
                Failure::new(Failure::BAD_CONTENT_ENCODING, format!("Error while processing content unencoding: {}", reason))
            }
            Error::Protocol(message) => match stage {
                Stage::Connect => Failure::new(Failure::COULDNT_CONNECT, message.clone()),
                Stage::Proxy => Failure::new(Failure::PROXY, message.clone()),
                _ => Failure::new(Failure::WEIRD_SERVER_REPLY, message.clone()),
            },
            Error::Stream { code, reason, .. } => {
                Failure::new(Failure::HTTP2_STREAM, format!("Stream error in the HTTP/2 framing layer (code {}): {}", code, reason))
            }
            Error::Closed => match stage {
                Stage::Send => Failure::new(Failure::SEND_ERROR, "Failure when sending data to the peer"),
                Stage::Head => Failure::new(Failure::GOT_NOTHING, "Empty reply from server"),
                _ => Failure::new(Failure::RECV_ERROR, "Failure when receiving data from the peer"),
            },
            Error::IO(io) => match stage {
                Stage::Resolve => Failure::new(Failure::COULDNT_RESOLVE_HOST, io.to_string()),
                Stage::Connect => Failure::new(Failure::COULDNT_CONNECT, io.to_string()),
                Stage::Proxy => Failure::new(Failure::PROXY, io.to_string()),
                Stage::Send => Failure::new(Failure::SEND_ERROR, format!("Failure when sending data to the peer: {}", io)),
                Stage::Head if io.kind() == std::io::ErrorKind::UnexpectedEof => Failure::new(Failure::GOT_NOTHING, "Empty reply from server"),
                Stage::Head | Stage::Receive => Failure::new(Failure::RECV_ERROR, format!("Failure when receiving data from the peer: {}", io)),
                Stage::Write => Failure::new(Failure::WRITE_ERROR, format!("Failure writing output to destination: {}", io)),
            },
        }
    }

    /// Whether `--retry` treats it as transient (curl's `retrycheck`:
    /// timeouts and names that did not resolve, and, with
    /// `--retry-connrefused`, a connection that could not be made).
    pub fn transient(&self, connection_refused_counts: bool) -> bool {
        matches!(self.code, Failure::OPERATION_TIMEDOUT | Failure::COULDNT_RESOLVE_HOST | Failure::COULDNT_RESOLVE_PROXY)
            || (connection_refused_counts && self.code == Failure::COULDNT_CONNECT)
    }
}

/// Where in a transfer an error came up, which decides its code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Resolving the host.
    Resolve,
    /// Connecting, TLS included.
    Connect,
    /// Talking to a proxy.
    Proxy,
    /// Sending the request.
    Send,
    /// Waiting for the response head.
    Head,
    /// Reading the response body.
    Receive,
    /// Writing the output.
    Write,
}
