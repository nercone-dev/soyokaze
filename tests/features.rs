//! What a build promises about the Cargo features it was built with.
//!
//! Every optional feature (`tls`, `http3`, `gzip`, `deflate`, `brotli`,
//! `zstd`) is checked both ways, so this runs in every build: with a feature
//! on, what it carries works; with it off, asking for it is
//! [`Error::Invalid`], never a silent downgrade such as plaintext served
//! where TLS was configured or a body sent uncoded under a coding's name.

use soyokaze::codecs::compression::{self, Compression, EncoderSettings};
use soyokaze::types::{Message, Port, Request, Response, Version};
use soyokaze::{Error, Handler, Identity, PlainTextResponse, Server, ServerConfig};

struct Hello;

impl Handler for Hello {
    async fn on_request(&self, _request: Request) -> Response {
        PlainTextResponse::new("hello")
    }
}

/// Whether TLS was built in; a function rather than `cfg!` inline, so an
/// assertion on it is not one on a constant.
fn tls() -> bool {
    cfg!(feature = "tls")
}

/// Whether HTTP/3 was built in; see [`tls`].
fn http3() -> bool {
    cfg!(feature = "http3")
}

fn built(coding: Compression) -> bool {
    match coding {
        Compression::Auto => true,
        Compression::Zstd => cfg!(feature = "zstd"),
        Compression::Brotli => cfg!(feature = "brotli"),
        Compression::Gzip => cfg!(feature = "gzip"),
        Compression::Deflate => cfg!(feature = "deflate"),
    }
}

const EVERY: [Compression; 4] = [Compression::Zstd, Compression::Brotli, Compression::Gzip, Compression::Deflate];

#[test]
fn a_coding_is_available_exactly_when_its_feature_is_built() {
    for coding in EVERY {
        assert_eq!(coding.available(), built(coding), "{coding}");
        assert_eq!(Compression::CODINGS.contains(&coding), built(coding), "{coding} is offered only when built");
    }

    assert!(Compression::Auto.available(), "Auto names no codec");
}

#[test]
fn the_advertised_field_names_exactly_the_built_codings_in_order() {
    let named: Vec<&str> = Compression::ACCEPTED.split(", ").filter(|token| !token.is_empty()).collect();
    let built: Vec<&str> = Compression::CODINGS.iter().map(Compression::as_str).collect();

    assert_eq!(named, built);
    assert_eq!(Compression::COUNT, 5, "the table size counts every variant, built or not");
}

#[test]
fn a_coding_left_out_is_refused_as_invalid_and_one_built_round_trips() {
    let body = vec![b'x'; 8192];

    for coding in EVERY {
        match coding.encode(&body) {
            Ok(encoded) => {
                assert!(built(coding), "{coding} encoded without its feature");
                assert_eq!(coding.decode(&encoded, 1 << 20).expect("what was encoded decodes"), body);
            }
            Err(failure) => {
                assert!(!built(coding), "{coding} failed with its feature built: {failure}");
                assert_eq!(failure, compression::Error::Unavailable(coding));
                assert!(matches!(Error::from(failure), Error::Invalid(_)), "a coding left out is a configuration mistake");
            }
        }

        match coding.decode(b"\0\0\0\0", 1024) {
            Err(compression::Error::Unavailable(refused)) => assert!(!built(coding) && refused == coding),
            _ => assert!(built(coding), "{coding} decoded without its feature"),
        }
    }
}

#[test]
fn a_body_arriving_in_a_coding_left_out_is_handed_on_as_it_came() {
    for coding in EVERY {
        let applied = Compression::applied(std::iter::once(coding.as_str()));
        assert_eq!(applied, built(coding).then_some(coding), "{coding}");
    }
}

#[test]
fn an_explicit_coding_left_out_fails_the_message_rather_than_sending_it_plain() {
    for coding in EVERY {
        let mut message = Message::response(200, Version::V1_1);
        message.body = Some(soyokaze::Body::Data(vec![b'a'; 4096].into()));
        message.compression = Some(coding);

        match message.compress_with(None, &EncoderSettings::compact()) {
            Ok(()) => assert!(built(coding)),
            Err(error) => {
                assert!(!built(coding), "{coding}: {error}");
                assert!(matches!(error, Error::Invalid(_)));
                assert!(!message.headers.contains("content-encoding"), "no coding is named for octets that were never coded");
            }
        }
    }
}

#[tokio::test]
async fn an_identity_without_tls_is_refused_rather_than_served_in_plaintext() {
    let config = ServerConfig { identity: Some(Identity::new(vec![b"certificate".to_vec()], b"key".to_vec())), ..ServerConfig::default() };
    let result = Server::new(config).serve(Hello, &[Port::TCP(0)]).await;

    match result {
        Err(Error::Invalid(reason)) => {
            assert!(!tls());
            assert!(reason.contains("`tls`"), "the error names the feature: {reason}");
        }
        // With TLS built, the certificate above is refused as TLS.
        Err(Error::TLS(_)) => assert!(tls()),
        other => panic!("an identity that cannot be served was accepted: {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn a_quic_port_without_http3_is_refused() {
    let result = Server::new(ServerConfig::default()).serve(Hello, &[Port::QUIC(0)]).await;

    match result {
        Err(Error::Invalid(reason)) => {
            assert!(!http3());
            assert!(reason.contains("`http3`"), "the error names the feature: {reason}");
        }
        // With HTTP/3 built, a QUIC port without an identity is refused as TLS.
        Err(Error::TLS(_)) => assert!(http3()),
        other => panic!("a QUIC port without HTTP/3 or an identity was accepted: {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn a_secure_url_without_tls_is_refused_rather_than_sent_in_plaintext() {
    if tls() {
        return;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
    let port = listener.local_addr().expect("its address").port();
    let client = soyokaze::Client::default();
    let url = soyokaze::URL::parse(&format!("https://127.0.0.1:{port}/")).expect("a URL");

    match client.open(&url).await {
        Err(Error::Invalid(reason)) => assert!(reason.contains("`tls`"), "the error names the feature: {reason}"),
        other => panic!("a secure URL was dialled without TLS: {:?}", other.map(|_| ())),
    }
}
