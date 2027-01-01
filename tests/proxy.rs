//! Proxies: `Proxy::parse`, `no_proxy`, the environment, and the HTTP
//! `CONNECT` (RFC 9110 §9.3.6) and SOCKS5 (RFC 1928, RFC 1929) handshakes
//! against scripted peers.

use std::collections::HashMap;

use soyokaze::errors::Error;
use soyokaze::proxy::{NoProxy, NoProxyEntry, Proxy, ProxyCredentials, ProxyEnvironment, ProxyScheme, ProxyTunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

// RFC 7617 §2's example credentials and their Basic encoding.
const ALADDIN: &str = "Aladdin";
const SESAME: &str = "open sesame";
const ALADDIN_BASIC: &str = "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==";

fn aladdin() -> ProxyCredentials {
    ProxyCredentials { username: ALADDIN.into(), password: SESAME.into() }
}

/// Reads exactly `expected.len()` octets from the peer side and checks them.
async fn expect(peer: &mut DuplexStream, expected: &[u8]) {
    let mut received = vec![0u8; expected.len()];
    peer.read_exact(&mut received).await.expect("the client wrote fewer octets than expected");
    assert_eq!(received, expected, "client wrote {:?}", String::from_utf8_lossy(&received));
}

/// Checks the client wrote nothing more: the peer sees end of stream.
async fn expect_nothing(mut peer: DuplexStream) {
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "client wrote {rest:?}");
}

/// Runs an HTTP CONNECT to `host:port` against a peer that checks the
/// request and writes `reply`, returning the result and the client side.
async fn connect_http(
    host: &str,
    port: u16,
    credentials: Option<ProxyCredentials>,
    request: &'static [u8],
    reply: &'static [u8],
) -> (Result<(), Error>, DuplexStream) {
    let (mut client, mut peer) = duplex(64 * 1024);
    let script = tokio::spawn(async move {
        expect(&mut peer, request).await;
        peer.write_all(reply).await.unwrap();
    });
    let result = ProxyTunnel::default().http(&mut client, host, port, credentials.as_ref()).await;
    script.await.unwrap();

    (result, client)
}

/// Runs only the reply half against `reply`.
async fn read_reply(tunnel: ProxyTunnel, reply: &[u8]) -> Result<u16, Error> {
    let (mut client, mut peer) = duplex(64 * 1024);
    let reply = reply.to_vec();
    let script = tokio::spawn(async move {
        let _ = peer.write_all(&reply).await;
    });
    let result = tunnel.read_http_reply(&mut client).await;
    drop(client);
    script.await.unwrap();

    result
}

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();

    move |name| map.get(name).cloned()
}

// ---------------------------------------------------------------- Proxy::parse

#[test]
fn a_proxy_url_with_credentials_and_a_port_is_read() {
    let proxy = Proxy::parse("http://Aladdin:open%20sesame@proxy.example:3128").unwrap();

    assert_eq!(proxy.scheme, ProxyScheme::HTTP);
    assert_eq!(proxy.host, "proxy.example");
    assert_eq!(proxy.port, 3128);
    // RFC 3986 §3.2.1: the userinfo is percent-decoded.
    assert_eq!(proxy.credentials, Some(aladdin()));
}

#[test]
fn each_scheme_has_its_default_port() {
    assert_eq!(Proxy::parse("http://proxy.example").unwrap().port, 80);
    assert_eq!(Proxy::parse("https://proxy.example").unwrap().port, 443);
    assert_eq!(Proxy::parse("socks5://proxy.example").unwrap().port, 1080);
    assert_eq!(Proxy::parse("socks5h://proxy.example").unwrap().port, 1080);
    // RFC 3986 §3.2.3: an empty port is the scheme's default.
    assert_eq!(Proxy::parse("http://proxy.example:").unwrap().port, 80);
}

#[test]
fn the_four_schemes_are_read_case_insensitively() {
    // RFC 3986 §3.1: schemes are case-insensitive.
    assert_eq!(Proxy::parse("HTTP://p").unwrap().scheme, ProxyScheme::HTTP);
    assert_eq!(Proxy::parse("Https://p").unwrap().scheme, ProxyScheme::HTTPS);
    assert_eq!(Proxy::parse("SOCKS5://p").unwrap().scheme, ProxyScheme::SOCKS5);
    assert_eq!(Proxy::parse("socks5H://p").unwrap().scheme, ProxyScheme::SOCKS5H);
}

#[test]
fn only_socks5_leaves_name_resolution_to_the_client() {
    assert!(!ProxyScheme::SOCKS5.resolves_remotely());
    assert!(ProxyScheme::SOCKS5H.resolves_remotely());
    assert!(ProxyScheme::HTTP.resolves_remotely());
    assert!(ProxyScheme::HTTPS.resolves_remotely());
}

#[test]
fn a_value_without_a_scheme_is_an_http_proxy() {
    let proxy = Proxy::parse("proxy.example:3128").unwrap();

    assert_eq!((proxy.scheme, proxy.host.as_str(), proxy.port), (ProxyScheme::HTTP, "proxy.example", 3128));

    let proxy = Proxy::parse("user:pass@10.0.0.1").unwrap();
    assert_eq!((proxy.scheme, proxy.host.as_str(), proxy.port), (ProxyScheme::HTTP, "10.0.0.1", 80));
    assert_eq!(proxy.credentials.unwrap().password, "pass");
}

#[test]
fn an_ipv6_literal_is_bracketed_in_the_url_and_bare_in_the_host() {
    // RFC 3986 §3.2.2: an IPv6 literal is enclosed in brackets.
    let proxy = Proxy::parse("socks5h://[2001:db8::1]:9050").unwrap();
    assert_eq!((proxy.host.as_str(), proxy.port), ("2001:db8::1", 9050));

    let proxy = Proxy::parse("http://[::1]").unwrap();
    assert_eq!((proxy.host.as_str(), proxy.port), ("::1", 80));
}

#[test]
fn an_ipv6_literal_without_brackets_is_refused() {
    assert!(matches!(Proxy::parse("http://2001:db8::1:8080"), Err(Error::Invalid(_))));
    assert!(matches!(Proxy::parse("http://[2001:db8::1"), Err(Error::Invalid(_))));
    assert!(matches!(Proxy::parse("http://[proxy.example]:80"), Err(Error::Invalid(_))));
    assert!(matches!(Proxy::parse("http://[::1]x"), Err(Error::Invalid(_))));
}

#[test]
fn a_root_path_is_accepted_and_any_other_path_is_refused() {
    assert_eq!(Proxy::parse("http://proxy.example:3128/").unwrap().port, 3128);

    for url in ["http://proxy.example/path", "http://proxy.example/?q", "http://proxy.example?q", "http://proxy.example#f", "http://proxy.example//"] {
        assert!(matches!(Proxy::parse(url), Err(Error::Invalid(_))), "{url}");
    }
}

#[test]
fn an_unknown_scheme_is_refused() {
    for url in ["socks4://proxy.example", "ftp://proxy.example", "socks://proxy.example", "://proxy.example"] {
        assert!(matches!(Proxy::parse(url), Err(Error::Invalid(_))), "{url}");
    }
}

#[test]
fn a_port_outside_1_to_65535_is_refused() {
    for url in ["http://p:0", "http://p:65536", "http://p:99999999999", "http://p:80a", "http://p:-1", "http://p:+80"] {
        assert!(matches!(Proxy::parse(url), Err(Error::Invalid(_))), "{url}");
    }

    assert_eq!(Proxy::parse("http://p:65535").unwrap().port, 65535);
}

#[test]
fn an_empty_or_malformed_host_is_refused() {
    for url in ["http://", "http://:8080", "http://user@", "http://pro xy", "http://pröxy.example", "http://proxy\r\n.example"] {
        assert!(matches!(Proxy::parse(url), Err(Error::Invalid(_))), "{url:?}");
    }
}

#[test]
fn a_username_alone_has_an_empty_password() {
    let proxy = Proxy::parse("http://user@proxy.example").unwrap();

    assert_eq!(proxy.credentials, Some(ProxyCredentials { username: "user".into(), password: String::new() }));
    // RFC 7617 §2: base64("user:").
    assert_eq!(proxy.authorization().as_deref(), Some("Basic dXNlcjo="));
}

#[test]
fn an_empty_userinfo_means_no_credentials() {
    assert_eq!(Proxy::parse("http://@proxy.example").unwrap().credentials, None);
}

#[test]
fn the_first_colon_separates_the_password_which_may_hold_more() {
    // RFC 3986 §3.2.1 (user:password); the password keeps later colons.
    let proxy = Proxy::parse("http://u:a:b%40c@proxy.example").unwrap();

    assert_eq!(proxy.credentials, Some(ProxyCredentials { username: "u".into(), password: "a:b@c".into() }));
}

#[test]
fn a_colon_in_an_http_proxy_username_is_refused_but_not_in_a_socks_one() {
    // RFC 7617 §2: a user-id containing a colon is invalid for Basic.
    assert!(matches!(Proxy::parse("http://a%3Ab:pw@proxy.example"), Err(Error::Invalid(_))));
    assert!(matches!(Proxy::parse("https://a%3Ab:pw@proxy.example"), Err(Error::Invalid(_))));
    // RFC 7617 §2: no control characters.
    assert!(matches!(Proxy::parse("http://a:p%0Aw@proxy.example"), Err(Error::Invalid(_))));

    let proxy = Proxy::parse("socks5://a%3Ab:pw@proxy.example").unwrap();
    assert_eq!(proxy.credentials.unwrap().username, "a:b");
}

#[test]
fn credentials_that_are_not_utf8_are_refused() {
    assert!(matches!(Proxy::parse("socks5://%FF:pw@proxy.example"), Err(Error::Invalid(_))));
}

#[test]
fn an_error_never_repeats_the_password() {
    for url in ["http://user:s3cret@pro xy", "http://user:s3cret@proxy/path", "gopher://user:s3cret@proxy", "http://user:s3cret@proxy:0"] {
        let error = Proxy::parse(url).unwrap_err();
        assert!(!error.to_string().contains("s3cret"), "{url}: {error}");
    }
}

#[test]
fn the_debug_form_leaves_the_password_out() {
    let proxy = Proxy::parse("http://user:s3cret@proxy.example").unwrap();

    assert!(!format!("{proxy:?}").contains("s3cret"));
    assert!(format!("{proxy:?}").contains("user"));
}

#[test]
fn the_authorization_is_rfc_7617s_basic_encoding() {
    // RFC 7617 §2's example: Aladdin / open sesame.
    let proxy = Proxy { scheme: ProxyScheme::HTTP, host: "p".into(), port: 80, credentials: Some(aladdin()) };

    assert_eq!(proxy.authorization().as_deref(), Some(ALADDIN_BASIC));
    assert_eq!(Proxy::parse("http://p").unwrap().authorization(), None);
}

#[test]
fn credentials_are_encoded_as_utf8() {
    // RFC 7617 §2.1: with charset UTF-8, "test" / "123£" encodes as
    // dGVzdDoxMjPCow==.
    let credentials = ProxyCredentials { username: "test".into(), password: "123\u{00A3}".into() };

    assert_eq!(credentials.basic().unwrap(), "Basic dGVzdDoxMjPCow==");
}

// ---------------------------------------------------------------- NoProxy

#[test]
fn a_name_matches_itself_and_its_subdomains_with_or_without_a_leading_dot() {
    for list in ["example.com", ".example.com", "*.example.com"] {
        let no_proxy = NoProxy::parse(list);

        assert!(no_proxy.matches("example.com", 443), "{list}");
        assert!(no_proxy.matches("a.example.com", 443), "{list}");
        assert!(no_proxy.matches("a.b.example.com", 80), "{list}");
        assert!(!no_proxy.matches("badexample.com", 443), "{list}: a suffix not at a label boundary");
        assert!(!no_proxy.matches("example.com.evil", 443), "{list}");
        assert!(!no_proxy.matches("com", 443), "{list}");
    }
}

#[test]
fn names_compare_case_insensitively_and_ignore_a_trailing_dot() {
    let no_proxy = NoProxy::parse("Example.COM.");

    assert!(no_proxy.matches("EXAMPLE.com", 443));
    assert!(no_proxy.matches("a.example.com.", 443));
    assert!(no_proxy.matches("example.com.", 443));
}

#[test]
fn a_lone_star_matches_every_host() {
    let no_proxy = NoProxy::parse("*");

    assert!(no_proxy.matches("example.com", 443));
    assert!(no_proxy.matches("10.1.2.3", 80));
    assert!(no_proxy.matches("[::1]", 8080));
}

#[test]
fn an_ip_literal_matches_exactly() {
    let no_proxy = NoProxy::parse("192.168.1.1, ::1");

    assert!(no_proxy.matches("192.168.1.1", 80));
    assert!(!no_proxy.matches("192.168.1.10", 80));
    assert!(!no_proxy.matches("1.192.168.1.1", 80));
    assert!(no_proxy.matches("::1", 80));
    assert!(no_proxy.matches("[::1]", 80));
    assert!(no_proxy.matches("0:0:0:0:0:0:0:1", 80));
    assert!(!no_proxy.matches("::2", 80));
}

#[test]
fn a_cidr_block_matches_the_addresses_inside_it() {
    let no_proxy = NoProxy::parse("10.0.0.0/8,172.16.0.0/12,fd00::/8");

    assert!(no_proxy.matches("10.0.0.1", 80));
    assert!(no_proxy.matches("10.255.255.255", 80));
    assert!(!no_proxy.matches("11.0.0.1", 80));
    assert!(no_proxy.matches("172.31.255.1", 80));
    assert!(!no_proxy.matches("172.32.0.1", 80));
    assert!(no_proxy.matches("fd12:3456::1", 80));
    assert!(no_proxy.matches("[fdff::1]", 80));
    assert!(!no_proxy.matches("fe80::1", 80));
}

#[test]
fn a_zero_prefix_covers_its_whole_family_only() {
    let no_proxy = NoProxy::parse("0.0.0.0/0");

    assert!(no_proxy.matches("203.0.113.9", 80));
    assert!(!no_proxy.matches("2001:db8::1", 80));
    assert!(!no_proxy.matches("example.com", 80));
}

#[test]
fn an_address_block_never_matches_a_name_nor_a_name_an_address() {
    assert!(!NoProxy::parse("10.0.0.0/8").matches("10.example", 80));
    // `0.1` is not an address, so it is a name; it must not match the
    // dotted address 10.0.0.1 by its suffix.
    assert!(!NoProxy::parse("0.1").matches("10.0.0.1", 80));
}

#[test]
fn a_port_restricts_an_entry_to_that_port() {
    let no_proxy = NoProxy::parse("example.com:8080, 10.0.0.1:80, [::1]:8443, [fd00::/8]:443");

    assert!(no_proxy.matches("example.com", 8080));
    assert!(no_proxy.matches("a.example.com", 8080));
    assert!(!no_proxy.matches("example.com", 443));
    assert!(no_proxy.matches("10.0.0.1", 80));
    assert!(!no_proxy.matches("10.0.0.1", 443));
    assert!(no_proxy.matches("[::1]", 8443));
    assert!(!no_proxy.matches("::1", 443));
    assert!(no_proxy.matches("fd00::5", 443));
    assert!(!no_proxy.matches("fd00::5", 80));
}

#[test]
fn whitespace_around_entries_is_ignored() {
    let no_proxy = NoProxy::parse("  localhost ,\t127.0.0.1 ,  ");

    assert!(no_proxy.matches("localhost", 80));
    assert!(no_proxy.matches("127.0.0.1", 80));
    assert_eq!(no_proxy.entries().len(), 2);
}

#[test]
fn malformed_entries_are_skipped_and_the_rest_still_apply() {
    let no_proxy = NoProxy::parse("10.0.0.0/33, exa mple, :80, example.com:0, example.com:99999, [example.com], [::1, ::1/129, , internal.example");

    assert_eq!(no_proxy.entries(), &[NoProxyEntry::Name { name: "internal.example".into(), port: None }]);
    assert!(no_proxy.matches("internal.example", 80));
    assert!(!no_proxy.matches("10.0.0.1", 80));
}

#[test]
fn the_number_of_entries_is_bounded() {
    let list = (0..NoProxy::MAX_ENTRIES + 10).map(|index| format!("host{index}.example")).collect::<Vec<_>>().join(",");

    assert_eq!(NoProxy::parse(&list).entries().len(), NoProxy::MAX_ENTRIES);
}

#[test]
fn an_empty_list_matches_nothing() {
    assert!(!NoProxy::parse("").matches("example.com", 80));
    assert!(!NoProxy::default().matches("127.0.0.1", 80));
}

// ---------------------------------------------------------------- environment

#[test]
fn uppercase_http_proxy_is_never_read() {
    // httpoxy (CVE-2016-5385): under CGI, a request's `Proxy:` header field
    // becomes HTTP_PROXY.
    let environment = ProxyEnvironment::from_lookup(lookup(&[("HTTP_PROXY", "http://attacker.example:8080")])).unwrap();

    assert_eq!(environment.http, None);
    assert_eq!(environment.select("http", "example.com", 80), None);
}

#[test]
fn lowercase_http_proxy_is_read() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("http_proxy", "proxy.example:3128"), ("HTTP_PROXY", "http://attacker.example")])).unwrap();

    assert_eq!(environment.select("http", "example.com", 80).unwrap().host, "proxy.example");
}

#[test]
fn the_lowercase_name_wins_when_both_are_set() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[
        ("https_proxy", "http://lower.example"),
        ("HTTPS_PROXY", "http://upper.example"),
        ("all_proxy", "http://lower-all.example"),
        ("ALL_PROXY", "http://upper-all.example"),
        ("no_proxy", "lower.internal"),
        ("NO_PROXY", "upper.internal"),
    ]))
    .unwrap();

    assert_eq!(environment.https.unwrap().host, "lower.example");
    assert_eq!(environment.all.unwrap().host, "lower-all.example");
    assert!(environment.no_proxy.matches("lower.internal", 80));
    assert!(!environment.no_proxy.matches("upper.internal", 80));
}

#[test]
fn the_uppercase_name_is_read_when_the_lowercase_one_is_unset_or_empty() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[
        ("HTTPS_PROXY", "http://upper.example"),
        ("all_proxy", ""),
        ("ALL_PROXY", "socks5h://upper-all.example"),
        ("no_proxy", "  "),
        ("NO_PROXY", "upper.internal"),
    ]))
    .unwrap();

    assert_eq!(environment.https.unwrap().host, "upper.example");
    assert_eq!(environment.all.unwrap().scheme, ProxyScheme::SOCKS5H);
    assert!(environment.no_proxy.matches("upper.internal", 80));
}

#[test]
fn an_empty_value_counts_as_unset() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("http_proxy", ""), ("https_proxy", " ")])).unwrap();

    assert_eq!(environment, ProxyEnvironment::default());
}

#[test]
fn websocket_schemes_follow_their_http_counterparts() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("http_proxy", "http://plain.example"), ("https_proxy", "http://secure.example")])).unwrap();

    assert_eq!(environment.select("http", "example.com", 80).unwrap().host, "plain.example");
    assert_eq!(environment.select("ws", "example.com", 80).unwrap().host, "plain.example");
    assert_eq!(environment.select("https", "example.com", 443).unwrap().host, "secure.example");
    assert_eq!(environment.select("WSS", "example.com", 443).unwrap().host, "secure.example");
}

#[test]
fn all_proxy_is_the_fallback() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("https_proxy", "http://secure.example"), ("all_proxy", "socks5://all.example")])).unwrap();

    assert_eq!(environment.select("http", "example.com", 80).unwrap().host, "all.example");
    assert_eq!(environment.select("ws", "example.com", 80).unwrap().host, "all.example");
    assert_eq!(environment.select("https", "example.com", 443).unwrap().host, "secure.example");
}

#[test]
fn no_proxy_sends_a_host_direct() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("all_proxy", "http://proxy.example"), ("no_proxy", "internal.example,10.0.0.0/8")])).unwrap();

    assert_eq!(environment.select("https", "api.internal.example", 443), None);
    assert_eq!(environment.select("http", "10.1.2.3", 80), None);
    assert!(environment.select("https", "example.com", 443).is_some());
}

#[test]
fn an_unknown_target_scheme_goes_direct() {
    let environment = ProxyEnvironment::from_lookup(lookup(&[("all_proxy", "http://proxy.example")])).unwrap();

    assert_eq!(environment.select("ftp", "example.com", 21), None);
}

#[test]
fn a_malformed_proxy_variable_is_refused_by_name_without_its_password() {
    let error = ProxyEnvironment::from_lookup(lookup(&[("https_proxy", "http://u:s3cret@proxy.example/path")])).unwrap_err();

    assert!(matches!(&error, Error::Invalid(reason) if reason.contains("https_proxy")), "{error}");
    assert!(!error.to_string().contains("s3cret"));
}

#[test]
fn the_process_environment_can_be_read() {
    // Whatever the environment holds, reading it either succeeds or names a
    // variable; it never panics.
    if let Err(error) = ProxyEnvironment::read() {
        assert!(matches!(error, Error::Invalid(_)));
    }
}

// ---------------------------------------------------------------- HTTP CONNECT

#[tokio::test]
async fn connect_sends_the_authority_form_and_a_matching_host() {
    // RFC 9112 §3.2.3 and its example; RFC 9110 §7.2 for Host.
    let (result, _) = connect_http(
        "server.example.com",
        80,
        None,
        b"CONNECT server.example.com:80 HTTP/1.1\r\nHost: server.example.com:80\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    )
    .await;

    result.unwrap();
}

#[tokio::test]
async fn connect_sends_proxy_authorization_when_there_are_credentials() {
    // RFC 9110 §11.7.2; RFC 7617 §2's example value.
    let (result, _) = connect_http(
        "example.com",
        443,
        Some(aladdin()),
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n",
        b"HTTP/1.1 200 Connection established\r\n\r\n",
    )
    .await;

    result.unwrap();
}

#[tokio::test]
async fn an_ipv6_target_is_bracketed_in_the_authority() {
    // RFC 9112 §3.2.3 (authority-form = uri-host ":" port), RFC 3986 §3.2.2.
    let request = b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n";
    let (result, _) = connect_http("2001:db8::1", 443, None, request, b"HTTP/1.1 200 OK\r\n\r\n").await;
    result.unwrap();

    let (result, _) = connect_http("[2001:db8::1]", 443, None, request, b"HTTP/1.1 200 OK\r\n\r\n").await;
    result.unwrap();

    let (result, _) =
        connect_http("192.0.2.1", 8443, None, b"CONNECT 192.0.2.1:8443 HTTP/1.1\r\nHost: 192.0.2.1:8443\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n").await;
    result.unwrap();
}

#[tokio::test]
async fn the_octets_after_the_head_belong_to_the_tunnel() {
    let (result, mut client) = connect_http(
        "example.com",
        443,
        None,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nVia: 1.1 proxy\r\n\r\n\x16\x03\x01tunnel",
    )
    .await;
    result.unwrap();

    let mut tunnel = Vec::new();
    client.read_to_end(&mut tunnel).await.unwrap();
    assert_eq!(tunnel, b"\x16\x03\x01tunnel");
}

#[tokio::test]
async fn a_2xx_reply_ignores_content_length_and_transfer_encoding() {
    // RFC 9110 §9.3.6: a client MUST ignore Content-Length or
    // Transfer-Encoding in a 2xx reply to CONNECT.
    let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    let (result, mut client) =
        connect_http("example.com", 443, None, request, b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\nHELLO").await;
    result.unwrap();

    let mut tunnel = Vec::new();
    client.read_to_end(&mut tunnel).await.unwrap();
    assert_eq!(tunnel, b"HELLO");
}

#[tokio::test]
async fn any_2xx_status_opens_the_tunnel() {
    // RFC 9110 §9.3.6: any 2xx response indicates the tunnel is up.
    for reply in [&b"HTTP/1.1 201 Created\r\n\r\n"[..], b"HTTP/1.0 204 No Content\r\n\r\n", b"HTTP/1.1 299 \r\n\r\n"] {
        assert_eq!(read_reply(ProxyTunnel::default(), reply).await.unwrap() / 100, 2);
    }

    let (result, _) =
        connect_http("example.com", 443, None, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", b"HTTP/1.0 204 No Content\r\n\r\n").await;
    result.unwrap();
}

#[tokio::test]
async fn a_407_is_an_error_that_names_the_status() {
    let reply = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\r\n";
    let (result, _) = connect_http("example.com", 443, None, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", reply).await;

    assert!(matches!(&result, Err(Error::Protocol(reason)) if reason.contains("407")), "{result:?}");
    assert_eq!(read_reply(ProxyTunnel::default(), reply).await.unwrap(), 407);
}

#[tokio::test]
async fn a_non_2xx_status_is_an_error() {
    for (reply, status) in [
        (&b"HTTP/1.1 403 Forbidden\r\n\r\n"[..], "403"),
        (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad", "502"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "101"),
        (b"HTTP/1.1 301 Moved\r\n\r\n", "301"),
    ] {
        let (result, _) = connect_http("example.com", 443, None, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", reply).await;

        assert!(matches!(&result, Err(Error::Protocol(reason)) if reason.contains(status)), "{result:?}");
    }
}

#[tokio::test]
async fn interim_responses_are_skipped() {
    // RFC 9110 §15.2: a client MUST be able to parse 1xx responses before
    // the final one, even when it does not expect them.
    let reply = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";

    assert_eq!(read_reply(ProxyTunnel::default(), reply).await.unwrap(), 200);
}

#[tokio::test]
async fn a_malformed_status_line_is_a_protocol_error() {
    // RFC 9112 §4: status-line = HTTP-version SP status-code SP [ reason ];
    // RFC 9112 §2.3: HTTP-version = "HTTP/" DIGIT "." DIGIT; RFC 9110 §15:
    // status codes are 100 to 599.
    for reply in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/2.0 200 OK\r\n\r\n",
        b"http/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 200OK\r\n\r\n",
        b"HTTP/1.1  200 OK\r\n\r\n",
        b"HTTP/1.1 600 Nope\r\n\r\n",
        b"HTTP/1.1 099 Low\r\n\r\n",
        b"HTTP/1.1 2x0 OK\r\n\r\n",
        b"HTTP/1.x 200 OK\r\n\r\n",
        b"ICY 200 OK\r\n\r\n",
        b"HTTP/1.1 200 O\x00K\r\n\r\n",
        b"\r\nHTTP/1.1 200 OK\r\n\r\n",
    ] {
        let result = read_reply(ProxyTunnel::default(), reply).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{:?}: {result:?}", String::from_utf8_lossy(reply));
    }
}

#[tokio::test]
async fn obs_text_in_the_reason_phrase_is_accepted() {
    // RFC 9112 §4: reason-phrase = 1*( HTAB / SP / VCHAR / obs-text ).
    assert_eq!(read_reply(ProxyTunnel::default(), b"HTTP/1.1 200 Conex\xE3o\tok\r\n\r\n").await.unwrap(), 200);
}

#[tokio::test]
async fn a_bare_lf_or_cr_is_refused() {
    for reply in [
        &b"HTTP/1.1 200 OK\n\n"[..],
        b"HTTP/1.1 200 OK\r\nVia: x\n\r\n",
        b"HTTP/1.1 200 OK\r\n\n",
        b"HTTP/1.1 200 OK\rX\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nVia: a\rb\r\n\r\n",
    ] {
        let result = read_reply(ProxyTunnel::default(), reply).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{:?}: {result:?}", String::from_utf8_lossy(reply));
    }
}

#[tokio::test]
async fn a_malformed_field_line_is_refused() {
    // RFC 9112 §5: field-line = field-name ":" OWS field-value OWS, the name
    // a token (RFC 9110 §5.1), the value without control octets but HTAB
    // (RFC 9110 §5.5).
    for reply in [
        &b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\n: empty name\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nVia: a\x00b\r\n\r\n",
    ] {
        let result = read_reply(ProxyTunnel::default(), reply).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{:?}: {result:?}", String::from_utf8_lossy(reply));
    }
}

#[tokio::test]
async fn an_oversized_head_is_a_limit_error() {
    let mut reply = b"HTTP/1.1 200 OK\r\n".to_vec();
    while reply.len() <= ProxyTunnel::MAX_HEAD {
        reply.extend_from_slice(b"X-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    reply.extend_from_slice(b"\r\n");

    assert!(matches!(read_reply(ProxyTunnel::default(), &reply).await, Err(Error::Limit(_))));

    // The ceiling is the caller's to set, and interim heads count toward it.
    let small = ProxyTunnel { max_head: 40 };
    assert!(matches!(read_reply(small, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n").await, Err(Error::Limit(_))));
    assert_eq!(read_reply(small, b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap(), 200);
}

#[tokio::test]
async fn a_head_cut_short_is_closed() {
    for reply in [&b""[..], b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nVia: x\r"] {
        assert!(matches!(read_reply(ProxyTunnel::default(), reply).await, Err(Error::Closed)));
    }
}

#[tokio::test]
async fn a_target_that_could_inject_a_line_is_refused_before_anything_is_written() {
    for host in ["example.com\r\nX-Evil: 1", "exa mple.com", "", "example.com:443", "[example.com]", "例え.jp"] {
        let (mut client, peer) = duplex(1024);
        let result = ProxyTunnel::default().http(&mut client, host, 443, None).await;
        drop(client);

        assert!(matches!(result, Err(Error::Invalid(_))), "{host:?}: {result:?}");
        expect_nothing(peer).await;
    }

    let (mut client, peer) = duplex(1024);
    assert!(matches!(ProxyTunnel::default().http(&mut client, "example.com", 0, None).await, Err(Error::Invalid(_))));
    drop(client);
    expect_nothing(peer).await;
}

#[tokio::test]
async fn credentials_basic_cannot_carry_are_refused_before_anything_is_written() {
    let (mut client, peer) = duplex(1024);
    let credentials = ProxyCredentials { username: "a:b".into(), password: "pw".into() };
    let result = ProxyTunnel::default().http(&mut client, "example.com", 443, Some(&credentials)).await;
    drop(client);

    assert!(matches!(result, Err(Error::Invalid(_))));
    expect_nothing(peer).await;
}

// ---------------------------------------------------------------- SOCKS5

/// A SOCKS5 success reply with an IPv4 bound address (RFC 1928 §6).
const BOUND_IPV4: &[u8] = &[0x05, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x1F, 0x90];

async fn socks5(host: &str, port: u16, credentials: Option<ProxyCredentials>, script: Vec<(Vec<u8>, Vec<u8>)>) -> (Result<(), Error>, DuplexStream) {
    let (mut client, mut peer) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        for (expected, reply) in script {
            expect(&mut peer, &expected).await;
            peer.write_all(&reply).await.unwrap();
        }
    });
    let result = ProxyTunnel::default().socks5(&mut client, host, port, credentials.as_ref()).await;
    task.await.unwrap();

    (result, client)
}

fn domain_request(name: &str, port: u16) -> Vec<u8> {
    let mut request = vec![0x05, 0x01, 0x00, 0x03, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

#[tokio::test]
async fn socks5_without_credentials_offers_only_no_authentication_and_sends_a_domain() {
    // RFC 1928 §3: 05 01 00; §4: 05 01 00 03 len name port.
    let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), BOUND_IPV4.to_vec())];
    let (result, _) = socks5("example.com", 443, None, script).await;

    result.unwrap();
}

#[tokio::test]
async fn socks5_sends_ip_literals_with_their_address_types() {
    // RFC 1928 §5: ATYP 01 is four octets, 04 is sixteen.
    let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (vec![0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x00, 0x50], BOUND_IPV4.to_vec())];
    let (result, _) = socks5("192.0.2.1", 80, None, script).await;
    result.unwrap();

    let mut v6 = vec![0x05, 0x01, 0x00, 0x04, 0x20, 0x01, 0x0d, 0xb8];
    v6.extend_from_slice(&[0; 11]);
    v6.extend_from_slice(&[0x01, 0x01, 0xBB]);
    for host in ["2001:db8::1", "[2001:db8::1]"] {
        let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (v6.clone(), BOUND_IPV4.to_vec())];
        let (result, _) = socks5(host, 443, None, script).await;
        result.unwrap();
    }
}

#[tokio::test]
async fn socks5_with_credentials_offers_both_methods_and_logs_in() {
    // RFC 1928 §3: 05 02 00 02; RFC 1929 §2: 01 ulen uname plen passwd,
    // and a status of 00 is success.
    let mut login = vec![0x01, ALADDIN.len() as u8];
    login.extend_from_slice(ALADDIN.as_bytes());
    login.push(SESAME.len() as u8);
    login.extend_from_slice(SESAME.as_bytes());

    let script = vec![(vec![0x05, 0x02, 0x00, 0x02], vec![0x05, 0x02]), (login, vec![0x01, 0x00]), (domain_request("example.com", 443), BOUND_IPV4.to_vec())];
    let (result, _) = socks5("example.com", 443, Some(aladdin()), script).await;

    result.unwrap();
}

#[tokio::test]
async fn socks5_with_credentials_skips_the_login_when_the_proxy_needs_none() {
    let script = vec![(vec![0x05, 0x02, 0x00, 0x02], vec![0x05, 0x00]), (domain_request("example.com", 443), BOUND_IPV4.to_vec())];
    let (result, _) = socks5("example.com", 443, Some(aladdin()), script).await;

    result.unwrap();
}

#[tokio::test]
async fn a_refused_login_is_an_error() {
    // RFC 1929 §2: a status other than 00 is failure.
    let mut login = vec![0x01, ALADDIN.len() as u8];
    login.extend_from_slice(ALADDIN.as_bytes());
    login.push(SESAME.len() as u8);
    login.extend_from_slice(SESAME.as_bytes());

    let script = vec![(vec![0x05, 0x02, 0x00, 0x02], vec![0x05, 0x02]), (login, vec![0x01, 0x01])];
    let (result, _) = socks5("example.com", 443, Some(aladdin()), script).await;

    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}

#[tokio::test]
async fn no_acceptable_method_is_an_error() {
    // RFC 1928 §3: X'FF' means none of the methods listed is acceptable.
    let (result, _) = socks5("example.com", 443, None, vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0xFF])]).await;

    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}

#[tokio::test]
async fn a_method_that_was_not_offered_is_an_error() {
    // RFC 1928 §3: the server selects from the methods given.
    for method in [0x02, 0x01, 0x80] {
        let (result, _) = socks5("example.com", 443, None, vec![(vec![0x05, 0x01, 0x00], vec![0x05, method])]).await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{method:#x}: {result:?}");
    }
}

#[tokio::test]
async fn another_version_in_a_reply_is_an_error() {
    let (result, _) = socks5("example.com", 443, None, vec![(vec![0x05, 0x01, 0x00], vec![0x04, 0x00])]).await;
    assert!(matches!(result, Err(Error::Protocol(_))));

    let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), vec![0x04, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0, 80])];
    let (result, _) = socks5("example.com", 443, None, script).await;
    assert!(matches!(result, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn each_reply_code_is_reported_with_its_meaning() {
    // RFC 1928 §6.
    let meanings = [
        (0x01, "general SOCKS server failure"),
        (0x02, "connection not allowed by ruleset"),
        (0x03, "network unreachable"),
        (0x04, "host unreachable"),
        (0x05, "connection refused"),
        (0x06, "TTL expired"),
        (0x07, "command not supported"),
        (0x08, "address type not supported"),
    ];

    for (code, meaning) in meanings {
        let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), vec![0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])];
        let (result, _) = socks5("example.com", 443, None, script).await;

        assert!(matches!(&result, Err(Error::Protocol(reason)) if reason.to_lowercase().contains(&meaning.to_lowercase())), "{code:#x}: {result:?}");
    }

    // Any other non-zero code is an error too (RFC 1928 §6: X'09' to X'FF'
    // are unassigned).
    let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), vec![0x05, 0x09, 0x00, 0x01, 0, 0, 0, 0, 0, 0])];
    assert!(matches!(socks5("example.com", 443, None, script).await.0, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn the_bound_address_is_read_exactly_per_its_type() {
    // RFC 1928 §6: BND.ADDR is 4 octets for 01, 16 for 04, and a length
    // octet and that many for 03; BND.PORT is two octets. The tunnel's first
    // octets must follow untouched.
    let mut v6 = vec![0x05, 0x00, 0x00, 0x04];
    v6.extend_from_slice(&[0xAA; 16]);
    v6.extend_from_slice(&[0x01, 0xBB]);
    let mut domain = vec![0x05, 0x00, 0x00, 0x03, 16];
    domain.extend_from_slice(b"bound.example.co");
    domain.extend_from_slice(&[0x01, 0xBB]);
    let mut empty_domain = vec![0x05, 0x00, 0x00, 0x03, 0];
    empty_domain.extend_from_slice(&[0x00, 0x00]);

    for bound in [BOUND_IPV4.to_vec(), v6, domain, empty_domain] {
        let mut reply = bound.clone();
        reply.extend_from_slice(b"TUNNEL");
        let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), reply)];
        let (result, mut client) = socks5("example.com", 443, None, script).await;
        result.unwrap();

        let mut tunnel = Vec::new();
        client.read_to_end(&mut tunnel).await.unwrap();
        assert_eq!(tunnel, b"TUNNEL", "bound {bound:?}");
    }
}

#[tokio::test]
async fn an_unknown_bound_address_type_or_reserved_octet_is_an_error() {
    for reply in [vec![0x05, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0], vec![0x05, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0]] {
        let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), reply)];
        assert!(matches!(socks5("example.com", 443, None, script).await.0, Err(Error::Protocol(_))));
    }
}

#[tokio::test]
async fn a_proxy_that_closes_mid_handshake_is_closed() {
    let (result, _) = socks5("example.com", 443, None, vec![(vec![0x05, 0x01, 0x00], vec![0x05])]).await;
    assert!(matches!(result, Err(Error::Closed)), "{result:?}");

    let script = vec![(vec![0x05, 0x01, 0x00], vec![0x05, 0x00]), (domain_request("example.com", 443), vec![0x05, 0x00, 0x00, 0x04, 1, 2, 3])];
    let (result, _) = socks5("example.com", 443, None, script).await;
    assert!(matches!(result, Err(Error::Closed)), "{result:?}");
}

#[tokio::test]
async fn socks5_credentials_outside_1_to_255_octets_are_refused_before_anything_is_written() {
    // RFC 1929 §2: UNAME and PASSWD are each 1 to 255 octets.
    let long = "x".repeat(256);
    for credentials in [
        ProxyCredentials { username: String::new(), password: "pw".into() },
        ProxyCredentials { username: "user".into(), password: String::new() },
        ProxyCredentials { username: long.clone(), password: "pw".into() },
        ProxyCredentials { username: "user".into(), password: long.clone() },
    ] {
        let (mut client, peer) = duplex(1024);
        let result = ProxyTunnel::default().socks5(&mut client, "example.com", 443, Some(&credentials)).await;
        drop(client);

        assert!(matches!(result, Err(Error::Invalid(_))), "{result:?}");
        expect_nothing(peer).await;
    }

    let edge = "x".repeat(255);
    let mut login = vec![0x01, 255];
    login.extend_from_slice(edge.as_bytes());
    login.extend_from_slice(&[255]);
    login.extend_from_slice(edge.as_bytes());
    let script = vec![(vec![0x05, 0x02, 0x00, 0x02], vec![0x05, 0x02]), (login, vec![0x01, 0x00]), (domain_request("example.com", 443), BOUND_IPV4.to_vec())];
    socks5("example.com", 443, Some(ProxyCredentials { username: edge.clone(), password: edge }), script).await.0.unwrap();
}

#[tokio::test]
async fn a_socks5_target_name_longer_than_255_octets_is_refused_before_anything_is_written() {
    // RFC 1928 §5: the domain name's length is one octet.
    let (mut client, peer) = duplex(1024);
    let host = format!("{}.example", "a".repeat(250));
    let result = ProxyTunnel::default().socks5(&mut client, &host, 443, None).await;
    drop(client);

    assert!(matches!(result, Err(Error::Invalid(_))));
    expect_nothing(peer).await;
}

#[tokio::test]
async fn open_runs_the_handshake_the_scheme_calls_for() {
    let (mut client, mut peer) = duplex(1024);
    let proxy = Proxy::parse("socks5h://proxy.example").unwrap();
    let task = tokio::spawn(async move {
        expect(&mut peer, &[0x05, 0x01, 0x00]).await;
        peer.write_all(&[0x05, 0x00]).await.unwrap();
        expect(&mut peer, &domain_request("example.com", 443)).await;
        peer.write_all(BOUND_IPV4).await.unwrap();
    });
    ProxyTunnel::default().open(&mut client, &proxy, "example.com", 443).await.unwrap();
    task.await.unwrap();

    let (mut client, mut peer) = duplex(1024);
    let proxy = Proxy::parse("https://Aladdin:open%20sesame@proxy.example").unwrap();
    let task = tokio::spawn(async move {
        expect(&mut peer, format!("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: {ALADDIN_BASIC}\r\n\r\n").as_bytes())
            .await;
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    });
    ProxyTunnel::default().open(&mut client, &proxy, "example.com", 443).await.unwrap();
    task.await.unwrap();
}
