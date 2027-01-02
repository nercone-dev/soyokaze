use std::str::FromStr;

use bytes::Bytes;

use soyokaze::codecs::compression::Compression;
use soyokaze::types::{Body, HeaderCase, Headers, Message, Method, Port, Request, Response, Role, URL, Version};
use soyokaze::{Error, SetCookie};

#[test]
fn parses_an_ordinary_url() {
    let url = URL::parse("https://example.test/index.html?q=1#top").expect("a plain URL did not parse");

    assert_eq!(url.scheme, "https");
    assert_eq!(url.host, "example.test");
    assert_eq!(url.port, 443);
    assert_eq!(url.target, "/index.html?q=1", "RFC 9110 §4.2.5: the fragment is not part of the request target");
    assert!(url.is_secure());
}

#[test]
fn a_url_query_with_no_path_gets_an_origin_form_target() {
    // RFC 9112 §3.2.1: origin-form is an absolute path, optionally followed by a query.
    let url = URL::parse("http://example.test?x=1").expect("a URL with a bare query did not parse");
    assert_eq!(url.target, "/?x=1");
}

#[test]
fn a_url_host_is_lowercased() {
    // RFC 3986 §3.2.2: the host is case-insensitive, and normalizes to lowercase.
    assert_eq!(URL::parse("http://EXAMPLE.Test/").map(|url| url.host).ok().as_deref(), Some("example.test"));
}

#[test]
fn refuses_urls_that_parsers_read_with_different_hosts() {
    for text in [
        // WHATWG reads the backslash as a path separator; RFC 3986 does not.
        "http://good.test\\@evil.test/",
        "http://good.test\\evil.test/",
        // Whitespace and control octets anywhere.
        "http://exa mple.test/",
        "http://example.test/\tpath",
        "http://example.test/\r\nHost: evil",
        // Userinfo octets RFC 3986 §3.2.1 does not allow.
        "http://a b@example.test/",
        "http://user@name@example.test/",
        // Numeric hosts that are not a canonical dotted quad (WHATWG reads them as IPv4).
        "http://2130706433/",
        "http://0x7f.1/",
        "http://0177.0.0.1/",
        "http://127.1/",
        // Bracketed hosts that are not IPv6 addresses.
        "http://[cafe]/",
        "http://[1.2.3.4]/",
        // Ports outside 1-65535, or not digits.
        "http://example.test:0/",
        "http://example.test:65536/",
        "http://example.test:+80/",
        "http://example.test:-1/",
        // Schemes this crate cannot dial.
        "ftp://example.test/",
        "htps://example.test/",
    ] {
        assert!(matches!(URL::parse(text), Err(Error::Invalid(_))), "{text:?} should not parse");
    }
}

#[test]
fn accepts_canonical_numeric_and_well_formed_authorities() {
    assert_eq!(URL::parse("http://127.0.0.1:8080/").map(|url| (url.host, url.port)).ok(), Some(("127.0.0.1".to_owned(), 8080)));
    assert_eq!(URL::parse("http://user:p%41ss@example.test/").map(|url| url.host).ok().as_deref(), Some("example.test"));
    assert_eq!(URL::parse("http://example.test:/").map(|url| url.port).ok(), Some(80), "RFC 3986 §3.2.3: an empty port is the default");
    assert_eq!(URL::parse("http://[2001:DB8::1]/").map(|url| url.host).ok().as_deref(), Some("2001:db8::1"));
}

#[test]
fn append_lowercase_never_stores_a_name_lookups_cannot_see() {
    let mut headers = Headers::new();
    headers.append_lowercase("Content-Length", "5");

    assert!(headers.contains("content-length"));
    assert_eq!(headers.get("content-length"), Some("5"));
}

#[test]
fn compressing_a_response_adds_accept_encoding_to_an_existing_vary() {
    // RFC 9110 §12.5.5: a response selected by Accept-Encoding must list it in Vary.
    let mut response = Message::response(200, Version::V1_1);
    let mut headers = Headers::new();
    headers.append("vary", "Cookie");
    response.headers = headers;
    response.body = Some(Body::Data(Bytes::from(vec![b'a'; 4096])));
    response.compression = Some(Compression::Auto);

    response.compress(Some(Compression::Gzip)).expect("compressing failed");

    let headers = &response.headers;
    let vary: Vec<&str> = headers.get_all("vary").collect();
    assert!(vary.iter().any(|value| value.split(',').any(|token| token.trim().eq_ignore_ascii_case("accept-encoding"))), "{vary:?}");
}

#[test]
fn a_partial_response_is_not_decoded() {
    // RFC 9110 §14: a 206 carries a range of the coded representation.
    let coded = Compression::Gzip.encode(b"hello world").expect("encoding failed");
    let mut response = Message::response(206, Version::V1_1);
    let mut headers = Headers::new();
    headers.append("content-encoding", "gzip");
    headers.append("content-range", "bytes 0-4/31");
    response.headers = headers;
    response.body = Some(Body::Data(coded.slice(..5)));

    response.decompress(1 << 20).expect("a partial response must be left alone");
    assert_eq!(response.headers.get("content-encoding"), Some("gzip"));
}

/// RFC 9110 §8.4: decoding is the recipient's choice. A client undoes a
/// response's coding; a server hands a request body over as it arrived.
#[test]
fn only_a_client_decodes_what_it_receives() {
    let coded = Compression::Gzip.encode(b"hello world").expect("encoding failed");
    let received = |status: Option<u16>| {
        let mut message = match status {
            Some(status) => Message::response(status, Version::V2_0),
            None => Message::request(Method::POST, "/", Version::V2_0),
        };
        message.headers.append("content-encoding", "gzip");
        message.body = Some(Body::Data(coded.clone()));
        message
    };

    let mut response = received(Some(200));
    response.decode_received(Role::UserAgent, 1 << 20, 1024).expect("decoding failed");
    assert_eq!(response.headers.get("content-encoding"), None);
    assert_eq!(response.body, Some(Body::Data(Bytes::from_static(b"hello world"))));

    let mut request = received(None);
    request.decode_received(Role::Origin, 1 << 20, 1024).expect("a server must leave the body alone");
    assert_eq!(request.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(request.body, Some(Body::Data(coded.clone())));
}

/// RFC 9110 §8.6: a sender that knows a stream's length says it in
/// `Content-Length`, never on a 1xx or a 204, and a `Content-Length` that is
/// not the length of the content is refused rather than sent.
#[test]
fn a_stream_is_measured_into_content_length() {
    let stream = |length: Option<u64>| Body::Stream(soyokaze::types::BodyStream::new(&b"hello"[..], length));

    let mut response = Message::response(200, Version::V2_0);
    response.body = Some(stream(Some(5)));
    response.measure_stream().expect("measuring failed");
    assert_eq!(response.headers.get_all("content-length").collect::<Vec<_>>(), ["5"]);

    for status in [103, 204] {
        let mut response = Message::response(status, Version::V2_0);
        response.body = Some(stream(Some(5)));
        response.measure_stream().expect("measuring failed");
        assert_eq!(response.headers.get("content-length"), None, "{status}");
    }

    let mut held = Message::response(200, Version::V2_0);
    held.headers.append("content-length", "5");
    held.body = Some(stream(None));
    held.measure_stream().expect("measuring failed");
    assert!(matches!(&held.body, Some(Body::Stream(stream)) if stream.length() == Some(5)));

    let mut wrong = Message::response(200, Version::V2_0);
    wrong.headers.append("content-length", "4");
    wrong.body = Some(stream(Some(5)));
    assert!(matches!(wrong.measure_stream(), Err(Error::Protocol(_))));

    // An inline body is framed by its own length and left alone.
    let mut inline = Message::response(200, Version::V2_0);
    inline.body = Some(Body::Data(Bytes::from_static(b"hello")));
    inline.measure_stream().expect("measuring failed");
    assert_eq!(inline.headers.get("content-length"), None);
    assert_eq!(inline.body, Some(Body::Data(Bytes::from_static(b"hello"))));
}

#[test]
fn fills_in_the_default_port_and_target() {
    let http = URL::parse("http://example.test").expect("a bare URL did not parse");
    assert_eq!((http.port, http.target.as_str()), (80, "/"));
    assert!(!http.is_secure());

    assert_eq!(URL::parse("wss://example.test").ok().map(|url| url.port), Some(443));
    assert_eq!(URL::parse("ws://example.test").ok().map(|url| url.port), Some(80));
    assert_eq!(URL::default_port("https"), 443);
    assert_eq!(URL::default_port("anything-else"), 80);
}

#[test]
fn lowercases_the_scheme_and_drops_userinfo() {
    let url = URL::parse("HTTPS://user:pass@example.test/").expect("a URL with userinfo did not parse");

    assert_eq!(url.scheme, "https");
    assert_eq!(url.host, "example.test");
}

#[test]
fn parses_an_address_literal() {
    let url = URL::parse("https://[2001:db8::1]:8443/path").expect("an IPv6 URL did not parse");

    assert_eq!(url.host, "2001:db8::1");
    assert_eq!(url.port, 8443);
    assert_eq!(url.authority(), "[2001:db8::1]:8443");

    let default = URL::parse("https://[2001:db8::1]/").expect("an IPv6 URL did not parse");
    assert_eq!(default.authority(), "[2001:db8::1]");
}

#[test]
fn omits_the_port_from_an_authority_when_it_is_the_default() {
    let url = URL::parse("https://example.test/").expect("a URL did not parse");
    assert_eq!(url.authority(), "example.test");

    let explicit = URL::parse("https://example.test:8443/").expect("a URL did not parse");
    assert_eq!(explicit.authority(), "example.test:8443");
}

#[test]
fn refuses_a_url_it_cannot_use() {
    for text in ["example.test/", "https://", "https://example.test:http/", "https://[2001:db8::1/", "https://[2001:db8::1]x/"] {
        assert!(matches!(URL::parse(text), Err(Error::Invalid(_))), "{text:?} should not parse");
    }
}

#[test]
fn versions_map_to_and_from_their_wire_forms() {
    for (version, alpn, text, major) in [
        (Version::V1_0, "http/1.0", "HTTP/1.0", 1),
        (Version::V1_1, "http/1.1", "HTTP/1.1", 1),
        (Version::V2_0, "h2", "HTTP/2", 2),
        (Version::V3_0, "h3", "HTTP/3", 3),
    ] {
        assert_eq!(version.alpn(), alpn);
        assert_eq!(version.as_str(), text);
        assert_eq!(version.to_string(), text);
        assert_eq!(version.major(), major);
        assert_eq!(Version::from_alpn(alpn.as_bytes()), Some(version));
        assert_eq!(Version::from_str(text), Ok(version));
    }

    assert_eq!(Version::from_alpn(b"spdy/3"), None);
    assert_eq!(Version::from_str("HTTP/9"), Err(()));
}

#[test]
fn methods_map_to_and_from_their_names() {
    for method in [Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::DELETE, Method::CONNECT, Method::OPTIONS, Method::TRACE, Method::PATCH] {
        assert_eq!(Method::from_str(method.as_str()), Ok(method));
        assert_eq!(method.to_string(), method.as_str());
    }

    // RFC 9110 §9.1: "The method token is case-sensitive", so `get` is a
    // method of its own rather than GET.
    let lower = Method::from_str("get").expect("get is a token");
    assert_ne!(lower, Method::GET, "method names are case sensitive");
    assert_eq!(lower.as_str(), "get");

    // §16.1: the set of methods is open; any token is one.
    let brew = Method::from_str("BREW").expect("BREW is a token");
    assert!(matches!(brew, Method::Other(_)));
    assert_eq!(brew.to_string(), "BREW");
}

/// RFC 9110 §9.1: `method = token`, and §5.6.2:
/// `token = 1*tchar`, `tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" /
/// "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA`.
#[test]
fn a_method_is_exactly_a_token() {
    for name in ["PROPFIND", "M-SEARCH", "QUERY", "a", "0", "!", "#$%&'*+-.^_`|~", "VERSION-CONTROL"] {
        let method = Method::from_str(name).unwrap_or_else(|()| panic!("{name:?} is a token"));
        assert_eq!(method.as_str(), name, "a method is kept exactly as written");
    }

    for name in ["", " ", "GET ", " GET", "G T", "G\tT", "(", ")", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "\\", "]", "{", "}", "\"", "Ü", "G\u{7f}"]
    {
        assert_eq!(Method::from_str(name), Err(()), "{name:?} is not a token");
        assert!(soyokaze::ExtensionMethod::new(name).is_err(), "{name:?} is not a token");
    }
}

#[test]
fn an_extension_method_is_held_up_to_its_capacity() {
    let capacity = soyokaze::ExtensionMethod::CAPACITY;
    assert!(capacity >= "UPDATEREDIRECTREF".len(), "the longest registered method fits");

    let longest = "M".repeat(capacity);
    assert_eq!(Method::from_str(&longest).map(|method| method.to_string()), Ok(longest.clone()));
    assert!(matches!(Method::from_bytes("M".repeat(capacity + 1).as_bytes()), Err(Error::Limit(_))));
    assert!(matches!(Method::from_bytes(b"NOT A TOKEN"), Err(Error::Invalid(_))));
}

/// A method has one form: the nine standard names are never an
/// `ExtensionMethod`, so equality between methods is equality of names.
#[test]
fn a_standard_name_is_never_an_extension_method() {
    for method in [Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::DELETE, Method::CONNECT, Method::OPTIONS, Method::TRACE, Method::PATCH] {
        assert!(soyokaze::ExtensionMethod::new(method.as_str()).is_err(), "{method} has a variant of its own");
        assert_eq!(Method::standard(method.as_str().as_bytes()), Some(method));
    }

    let a = Method::from_str("PROPFIND").expect("a token");
    let b = Method::Other(soyokaze::ExtensionMethod::new("PROPFIND").expect("a token"));
    assert_eq!(a, b);
    assert_ne!(a, Method::from_str("PROPPATCH").expect("a token"));
}

#[test]
fn safe_methods_are_idempotent_and_writes_mostly_are_not() {
    assert!(Method::GET.is_safe() && Method::GET.is_idempotent());
    assert!(Method::HEAD.is_safe() && Method::OPTIONS.is_safe() && Method::TRACE.is_safe());

    assert!(!Method::PUT.is_safe() && Method::PUT.is_idempotent());
    assert!(!Method::DELETE.is_safe() && Method::DELETE.is_idempotent());
    assert!(!Method::POST.is_safe() && !Method::POST.is_idempotent());
    assert!(!Method::PATCH.is_idempotent());
}

/// RFC 9110 §9.2.1 and §9.2.2 name the safe and idempotent methods this end
/// knows; one it does not know it cannot assume either of, and §9.2.2 has a
/// client not retry a non-idempotent request on its own unless it knows
/// better.
#[test]
fn an_extension_method_is_neither_safe_nor_idempotent() {
    for name in ["PROPFIND", "QUERY", "LOCK", "BREW"] {
        let method = Method::from_str(name).expect("a token");
        assert!(!method.is_safe(), "{name} is not known to be safe");
        assert!(!method.is_idempotent(), "{name} is not known to be idempotent");
    }
}

/// RFC 9110 §9.1 sets no rule against content in a request of a method it
/// does not define, and only a response to `HEAD` (§9.3.2) or a 2xx to
/// `CONNECT` (§9.3.6) is read without a body.
#[test]
fn an_extension_method_carries_a_body_and_its_response_one() {
    let method = Method::from_str("REPORT").expect("a token");
    let request = Request::new(method, "/").with_body("<report/>");
    assert!(request.body.is_some());

    let response = Message::response(200, Version::V1_1);
    assert!(!response.is_bodyless(Some(method)));
    assert!(!response.opens_tunnel(Some(method)));
}

#[test]
fn roles_split_into_clients_and_servers() {
    assert!(Role::UserAgent.is_client() && Role::Proxy.is_client());
    assert!(Role::Origin.is_server() && Role::Gateway.is_server());
    assert!(!Role::Tunnel.is_client() && !Role::Tunnel.is_server());
}

#[test]
fn header_case_follows_the_version() {
    assert_eq!(HeaderCase::from_version(Version::V1_1), HeaderCase::Title);
    assert_eq!(HeaderCase::from_version(Version::V2_0), HeaderCase::Lower);
    assert_eq!(HeaderCase::from_version(Version::V3_0), HeaderCase::Lower);
}

#[test]
fn header_case_rewrites_a_name() {
    assert_eq!(HeaderCase::Title.apply("content-type"), "Content-Type");
    assert_eq!(HeaderCase::Title.apply("SEC-WEBSOCKET-KEY"), "Sec-Websocket-Key");
    assert_eq!(HeaderCase::Title.apply("x"), "X");
    assert_eq!(HeaderCase::Title.apply(""), "");
    assert_eq!(HeaderCase::Lower.apply("Content-Type"), "content-type");
}

#[test]
fn header_lookup_ignores_case_and_keeps_every_value() {
    let mut headers = Headers::new();
    headers.append("Accept", "text/html");
    headers.append("accept", "application/json");

    assert!(headers.contains("ACCEPT"));
    assert_eq!(headers.get("Accept"), Some("text/html"), "get returns the first value");
    assert_eq!(headers.get_all("accept").collect::<Vec<_>>(), ["text/html", "application/json"]);
    assert_eq!(headers.len(), 2);
    assert_eq!(headers.iter().map(|(name, _)| name).collect::<Vec<_>>(), ["accept", "accept"]);
}

#[test]
fn inserting_replaces_and_removing_reports_whether_it_did() {
    let mut headers = Headers::new();
    headers.append("accept", "text/html");
    headers.append("accept", "application/json");

    headers.set("Accept", "*/*");
    assert_eq!(headers.get_all("accept").collect::<Vec<_>>(), ["*/*"]);

    assert!(headers.remove("ACCEPT"));
    assert!(!headers.remove("accept"));
    assert!(headers.is_empty());
}

#[tokio::test]
async fn a_body_reports_its_length_and_octets() {
    let data = Body::Data(Bytes::from_static(b"abc"));
    assert_eq!(data.len(), Some(3));
    assert_eq!(data.inline().as_deref(), Some(&b"abc"[..]));
    assert_eq!(data.bytes().await.ok().as_deref(), Some(&b"abc"[..]));

    let text = Body::Text("hello".to_owned());
    assert_eq!(text.len(), Some(5));
    assert!(!text.is_empty());

    let file = Body::File("/nonexistent".to_owned());
    assert_eq!(file.len(), None);
    assert_eq!(file.inline(), None);
    assert!(file.bytes().await.is_err());
}

#[tokio::test]
async fn a_file_body_reads_from_disk() {
    let path = std::env::temp_dir().join("soyokaze-body-test");
    tokio::fs::write(&path, b"on disk").await.expect("could not stage the fixture");

    let body = Body::File(path.to_string_lossy().into_owned());
    assert_eq!(body.bytes().await.ok().as_deref(), Some(&b"on disk"[..]));

    let _ = tokio::fs::remove_file(&path).await;
}

#[test]
fn a_message_knows_which_half_of_the_exchange_it_is() {
    let request = Message::request(Method::GET, "/", Version::V1_1);
    assert!(request.is_request() && !request.is_response());
    assert_eq!(request.target.as_deref(), Some("/"));

    let response = Message::response(204, Version::V2_0);
    assert!(response.is_response() && !response.is_request());
    assert!(!response.is_informational());

    assert!(Message::response(100, Version::V2_0).is_informational());
    assert!(Message::response(199, Version::V2_0).is_informational());
    assert!(!Message::response(200, Version::V2_0).is_informational());
}

#[test]
fn setting_a_header_replaces_every_field_of_that_name_and_keeps_the_others() {
    // RFC 9110 §5.3: a recipient may combine fields of one name, so "set"
    // must leave exactly one; fields of other names, and their order, stay.
    let mut headers = Headers::from([("Accept", "text/html"), ("X-Tag", "a"), ("accept", "text/plain")]);
    headers.set("ACCEPT", "application/json");

    let fields: Vec<(&str, &str)> = headers.iter().collect();
    assert_eq!(fields, [("x-tag", "a"), ("accept", "application/json")]);
    assert_eq!(headers.get("Accept"), Some("application/json"));
}

#[test]
fn appended_fields_of_one_name_all_survive_in_order() {
    // RFC 9110 §5.3: Set-Cookie in particular must never be folded together.
    let mut headers = Headers::new();
    headers.append("Set-Cookie", "a=1");
    headers.append("set-cookie", "b=2");

    assert_eq!(headers.get_all("SET-COOKIE").collect::<Vec<_>>(), ["a=1", "b=2"]);
    assert_eq!(headers.len(), 2);
    assert!(headers.remove("set-cookie"));
    assert!(headers.is_empty());
    assert!(!headers.remove("set-cookie"), "removing what is not there reports so");
}

#[test]
fn a_header_section_can_be_built_from_pairs() {
    let collected: Headers = vec![("a", "1"), ("b", "2")].into_iter().collect();
    let mut extended = Headers::new();
    extended.extend([("a", "1"), ("b", "2")]);

    assert_eq!(collected, Headers::from([("a", "1"), ("b", "2")]));
    assert_eq!(collected, extended);
}

#[test]
fn a_request_reads_its_path_and_query_from_the_target() {
    // RFC 9112 §3.2: the four forms of request-target.
    let origin = Request::new(Method::GET, "/a/b%2Fc?x=1&y=2#frag");
    assert_eq!(origin.path(), "/a/b%2Fc", "a path is not percent-decoded");
    assert_eq!(origin.query(), Some("x=1&y=2"));

    let absolute = Request::new(Method::GET, "http://example.test:8080/p?q");
    assert_eq!(absolute.path(), "/p");
    assert_eq!(absolute.query(), Some("q"));

    let bare = Request::new(Method::GET, "http://example.test");
    assert_eq!(bare.path(), "/", "an absolute URL with no path names the root");
    assert_eq!(bare.query(), None);

    assert_eq!(Request::new(Method::OPTIONS, "*").path(), "*");
    assert_eq!(Request::new(Method::CONNECT, "example.test:443").path(), "");
    assert_eq!(Request::new(Method::GET, "/").query(), None);
    assert_eq!(Request::new(Method::GET, "/?").query(), Some(""));
}

#[test]
fn query_parameters_are_decoded_as_a_form() {
    // WHATWG URL §5.1: `+` is a space, triplets are decoded, every pair is
    // kept in order, a name without `=` has an empty value.
    let request = Request::new(Method::GET, "/search?q=caf%C3%A9+au+lait&tag=a&tag=b&flag&&=empty");

    assert_eq!(
        request.params(),
        [
            ("q".to_owned(), "café au lait".to_owned()),
            ("tag".to_owned(), "a".to_owned()),
            ("tag".to_owned(), "b".to_owned()),
            ("flag".to_owned(), String::new()),
            (String::new(), "empty".to_owned()),
        ]
    );
    assert_eq!(request.param("tag").as_deref(), Some("a"), "the first of several wins");
    assert_eq!(request.param("missing"), None);
}

#[test]
fn a_request_joins_every_cookie_field() {
    // RFC 9113 §8.2.3 lets HTTP/2 split Cookie into one field per pair.
    let request = Request::new(Method::GET, "/").with_header("cookie", "a=1").with_header("cookie", "b=2; c=3");
    let cookies = request.cookies();

    assert_eq!(cookies.get("a"), Some("1"));
    assert_eq!(cookies.get("b"), Some("2"));
    assert_eq!(cookies.get("c"), Some("3"));
}

#[test]
fn a_request_asks_for_a_websocket_only_the_way_its_version_allows() {
    // RFC 6455 §4.1 for HTTP/1.1; RFC 8441 §4 and RFC 9220 §3 above it.
    let upgrade = Request::new(Method::GET, "/chat").with_header("upgrade", "websocket").with_header("connection", "keep-alive, Upgrade");
    assert!(upgrade.is_websocket());

    let mut connect = Request::new(Method::CONNECT, "/chat").with_header(":protocol", "websocket");
    connect.version = Version::V2_0;
    assert!(connect.is_websocket());

    let mut old = Request::new(Method::GET, "/chat").with_header("upgrade", "websocket").with_header("connection", "upgrade");
    old.version = Version::V1_0;
    assert!(!old.is_websocket(), "HTTP/1.0 has no upgrade");

    assert!(!Request::new(Method::GET, "/chat").is_websocket());
}

#[tokio::test]
async fn a_body_reads_as_octets_and_as_text() {
    let mut request = Request::new(Method::POST, "/").with_body("héllo");
    assert_eq!(request.bytes().await.expect("an inline body reads"), Bytes::from("héllo"));
    assert_eq!(request.text().await.expect("UTF-8 reads as text"), "héllo");

    let mut empty = Request::new(Method::GET, "/");
    assert!(empty.bytes().await.expect("no body reads as empty").is_empty());
    assert_eq!(empty.text().await.expect("no body reads as empty"), "");

    let mut binary = Response::new(200).with_body(vec![0xff, 0xfe]);
    assert!(binary.text().await.is_err(), "octets that are not UTF-8 are not text");
}

#[test]
fn a_request_and_a_response_cross_into_a_message_and_back_unchanged() {
    let request = Request::new(Method::PUT, "/item").with_header("x-a", "1").with_body("data");
    let message = Message::from(Request::new(Method::PUT, "/item").with_header("x-a", "1").with_body("data"));

    assert_eq!(message.method, Some(Method::PUT));
    assert_eq!(message.status_code, None);
    assert_eq!(Request::try_from(message).expect("a request message is a request"), request);

    let response = Response::new(201).with_header("location", "/item").with_body("made");
    let message = Message::from(Response::new(201).with_header("location", "/item").with_body("made"));

    assert_eq!(message.status_code, Some(201));
    assert_eq!(message.method, None);
    assert_eq!(Response::try_from(message).expect("a response message is a response"), response);

    assert!(Request::try_from(Message::response(200, Version::V1_1)).is_err());
    assert!(Response::try_from(Message::request(Method::GET, "/", Version::V1_1)).is_err());
}

#[test]
fn a_status_code_falls_in_exactly_one_class() {
    // RFC 9110 §15: the first digit is the class.
    for (code, class) in [(100, 1), (199, 1), (200, 2), (299, 2), (300, 3), (399, 3), (400, 4), (499, 4), (500, 5), (599, 5)] {
        let response = Response::new(code);
        let classes = [response.is_informational(), response.is_success(), response.is_redirection(), response.is_client_error(), response.is_server_error()];

        assert_eq!(classes.iter().filter(|&&set| set).count(), 1, "{code}");
        assert!(classes[class - 1], "{code}");
    }

    assert_eq!(Response::new(404).reason(), "Not Found");
}

#[test]
fn setting_a_cookie_appends_a_field_and_deleting_expires_it() {
    let mut response = Response::new(200);

    let mut cookie = SetCookie::new("session", "abc123");
    cookie.path = Some("/".to_owned());
    cookie.http_only = true;

    response.set_cookie(&cookie).expect("a well-formed cookie was refused");
    response.delete_cookie(cookie).expect("a well-formed cookie was refused");

    let values: Vec<&str> = response.headers.get_all("set-cookie").collect();

    assert_eq!(values.len(), 2);
    assert!(values[0].starts_with("session=abc123"));
    // RFC 6265bis §5.7: a cookie is removed by setting it again, with the
    // same name, domain and path, and an expiry in the past.
    assert!(values[1].starts_with("session=;"), "a deletion clears the value: {:?}", values[1]);
    assert!(values[1].contains("Max-Age=0"));
    assert!(values[1].contains("Path=/"), "the path must match for the deletion to reach the cookie");
}

#[test]
fn a_cookie_that_cannot_be_serialised_is_refused() {
    let mut response = Response::new(200);

    assert!(response.set_cookie(&SetCookie::new("bad name", "value")).is_err());
    assert!(response.set_cookie(&SetCookie::new("name", "with;semicolon")).is_err());
    assert!(response.headers.is_empty(), "a refused cookie adds nothing");
}

#[test]
fn an_error_becomes_a_bare_internal_server_error() {
    let failed: Result<Response, Error> = Err(Error::Protocol("secret detail".into()));
    let response = Response::from(failed);

    assert_eq!(response.status_code, 500);
    assert!(response.body.is_none(), "the error is not sent to the peer");
}

#[test]
fn a_port_carries_exactly_the_versions_of_its_transport() {
    use soyokaze::types::{Port, TransportKind, Version};

    for port in [Port::TCP(443), Port::UDS("/tmp/sock".into())] {
        assert_eq!(port.transport(), TransportKind::Stream);
        assert!(port.carries(Version::V1_0) && port.carries(Version::V1_1) && port.carries(Version::V2_0));
        assert!(!port.carries(Version::V3_0), "{port:?} must not carry a QUIC version");
    }

    let quic = Port::QUIC(443);
    assert_eq!(quic.transport(), TransportKind::QUIC);
    assert!(quic.carries(Version::V3_0));
    assert!(!quic.carries(Version::V1_1) && !quic.carries(Version::V2_0));
}

#[test]
fn a_version_names_the_transport_it_runs_over() {
    use soyokaze::types::{TransportKind, Version};

    assert_eq!(Version::V1_0.transport(), TransportKind::Stream);
    assert_eq!(Version::V1_1.transport(), TransportKind::Stream);
    assert_eq!(Version::V2_0.transport(), TransportKind::Stream);
    assert_eq!(Version::V3_0.transport(), TransportKind::QUIC);
}

#[test]
fn a_port_offers_only_what_its_transport_carries() {
    let versions = [Version::V3_0, Version::V2_0, Version::V1_1, Version::V1_0];

    assert_eq!(
        Port::TCP(443).offers(&versions),
        vec![Version::V2_0, Version::V1_1, Version::V1_0],
        "a TCP port offers every stream version, in the order it was configured",
    );
    assert_eq!(
        Port::UDS("/tmp/soyokaze.sock".to_owned()).offers(&versions),
        vec![Version::V2_0, Version::V1_1, Version::V1_0],
        "a Unix socket carries the same transport as TCP, so it offers the same versions",
    );

    // A QUIC endpoint settles its ALPN when it is stood up, before any
    // connection arrives, so it has to offer the one version it will run
    // rather than offer several and turn away whichever a peer picks.
    assert_eq!(Port::QUIC(443).offers(&versions), vec![Version::V3_0], "a QUIC port offers exactly the version it will run");
    assert!(Port::QUIC(443).offers(&[Version::V1_1, Version::V2_0]).is_empty(), "a QUIC port carries no stream version");
    assert!(Port::TCP(80).offers(&[Version::V3_0]).is_empty(), "a stream port carries no QUIC version");

    for offered in [Port::TCP(443).offers(&versions), Port::QUIC(443).offers(&versions)] {
        for version in &offered {
            assert!(versions.contains(version), "a port must never offer a version it was not configured with",);
        }
    }
}

#[test]
fn an_authority_is_written_the_same_way_from_parts_as_from_a_url() {
    // RFC 9110 §4.2: the port is elided when it is the scheme's own, and an
    // IPv6 literal wears the brackets it had in the URL.
    let cases = [
        ("https", "example.test", 443, "example.test"),
        ("https", "example.test", 8443, "example.test:8443"),
        ("http", "example.test", 80, "example.test"),
        ("http", "example.test", 8080, "example.test:8080"),
        ("wss", "example.test", 443, "example.test"),
        ("https", "::1", 443, "[::1]"),
        ("https", "::1", 8443, "[::1]:8443"),
    ];

    for (scheme, host, port, expected) in cases {
        assert_eq!(URL::authority_of(scheme, host, port), expected, "{scheme}://{host}:{port} produced the wrong authority");

        let url = URL::parse(&format!("{scheme}://{}:{port}/", if host.contains(':') { format!("[{host}]") } else { host.to_owned() }))
            .expect("the URL did not parse");
        assert_eq!(url.authority(), expected, "a parsed URL and its parts must agree on the authority");
    }
}

/// A message the caller has not sent or received carries nothing about a
/// connection: RFC 9110 gives none of these fields a wire form, and the crate
/// stamps them only where they are actually known.
#[test]
fn a_message_the_caller_built_has_crossed_nothing() {
    let message = Message::request(Method::GET, "/", Version::V1_1);

    assert_eq!(message.client, None, "a message the caller built has no access source");
    assert_eq!(message.compression, None, "a message the caller built is coded in nothing");
    assert!(!message.is_compressed(), "a message with no Content-Encoding is not compressed");
    assert_eq!(message.accepted(), None, "a message with no Accept-Encoding permits nothing");
}

/// RFC 9110 §8.4: `Content-Encoding` is what says a representation is coded.
#[test]
fn compressed_is_judged_from_content_encoding_alone() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Data(Bytes::from_static(b"not really gzip")));
    message.compression = Some(Compression::Gzip);

    assert!(!message.is_compressed(), "the field, not the intent, says whether a body is coded");

    message.headers.append("content-encoding", "gzip");
    assert!(message.is_compressed());
}

#[test]
fn compressing_sets_the_field_and_corrects_the_length() {
    let body = vec![b'a'; 4096];

    for coding in Compression::CODINGS {
        let mut message = Message::response(200, Version::V1_1);
        message.body = Some(Body::Data(Bytes::from(body.clone())));
        message.compression = Some(*coding);
        message.headers.append("content-length", body.len().to_string());

        message.compress(None).expect("an explicit coding did not apply");

        let headers = &message.headers;
        assert_eq!(headers.get("content-encoding"), Some(coding.as_str()), "{coding} must name itself");
        assert_eq!(message.compression, Some(*coding));

        let encoded = message.body.as_ref().and_then(Body::inline).expect("the body went missing");
        assert_eq!(headers.get("content-length"), Some(encoded.len().to_string().as_str()), "Content-Length must count the coded octets");
        assert_eq!(coding.decode(&encoded, 1 << 20).as_deref(), Ok(&body[..]), "{coding} did not encode the body it was given");
    }
}

/// RFC 9110 §8.4.1: a body already carrying a coding is not coded again — the
/// field would have to list both, and this crate never writes such a body.
#[test]
fn an_already_encoded_body_is_never_encoded_twice() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Data(Bytes::from_static(b"already coded")));
    message.headers.append("content-encoding", "gzip");
    message.compression = Some(Compression::Brotli);

    message.compress(None).expect("compressing did not run");

    assert_eq!(message.body, Some(Body::Data(Bytes::from_static(b"already coded"))));
    assert_eq!(message.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(message.compression, None, "a body left alone is coded in nothing this end applied");
}

/// A 1xx, a 204 and a 304 carry no content (RFC 9110 §15.2, §15.3.5, §15.4.5),
/// and a partial response carries a range of a representation, which coding it
/// afterwards would leave naming nothing (RFC 9110 §14.4).
#[test]
fn nothing_without_content_of_its_own_is_compressed() {
    let coded = |mut message: Message| {
        message.body = Some(Body::Data(Bytes::from(vec![b'a'; 4096])));
        message.compression = Some(Compression::Gzip);
        message.compress(None).expect("compressing did not run");
        message.is_compressed()
    };

    for status in [100, 103, 199, 204, 304, 206] {
        assert!(!coded(Message::response(status, Version::V1_1)), "{status} must not carry a coded body");
    }

    let mut ranged = Message::response(200, Version::V1_1);
    ranged.headers.append("content-range", "bytes 0-99/1000");
    assert!(!coded(ranged), "a partial representation must not be coded");

    let mut empty = Message::response(200, Version::V1_1);
    empty.body = Some(Body::Data(Bytes::new()));
    empty.compression = Some(Compression::Gzip);
    empty.compress(None).expect("compressing did not run");
    assert!(!empty.is_compressed(), "an empty body has nothing to code");

    assert!(!coded(Message::request(Method::CONNECT, "example.test:443", Version::V1_1)), "a tunnel carries no content");
}

/// RFC 9110 §12.5.3 permits coding a body when the peer named no preference,
/// but a peer that asked for nothing is likelier to be one that cannot decode.
#[test]
fn auto_sends_the_body_as_it_stands_when_nothing_is_accepted() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Data(Bytes::from(vec![b'a'; 4096])));
    message.compression = Some(Compression::Auto);

    message.compress(None).expect("compressing did not run");

    assert!(!message.is_compressed());
    assert_eq!(message.compression, None);
    assert_eq!(message.body.as_ref().and_then(Body::len), Some(4096));
}

/// RFC 9110 §12.5.5: a response that varies on Accept-Encoding must say so, or
/// a shared cache will hand one peer's coding to another.
#[test]
fn a_response_coded_from_accept_encoding_carries_vary() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Data(Bytes::from(vec![b'a'; 4096])));
    message.compression = Some(Compression::Auto);

    message.compress(Some(Compression::Zstd)).expect("compressing did not run");

    assert_eq!(message.compression, Some(Compression::Zstd));
    assert_eq!(message.headers.get("vary"), Some("Accept-Encoding"));

    let mut explicit = Message::response(200, Version::V1_1);
    explicit.body = Some(Body::Data(Bytes::from(vec![b'a'; 4096])));
    explicit.compression = Some(Compression::Gzip);
    explicit.compress(Some(Compression::Zstd)).expect("compressing did not run");

    assert_eq!(explicit.compression, Some(Compression::Gzip), "an explicit coding is what the caller asked for");
    assert!(!explicit.headers.contains("vary"), "a coding that did not vary must not say it did");
}

#[test]
fn decompressing_removes_the_field_and_corrects_the_length() {
    let body = vec![b'a'; 4096];

    for coding in Compression::CODINGS {
        let encoded = coding.encode(&body).expect("the fixture did not encode");

        let mut message = Message::response(200, Version::V1_1);
        message.body = Some(Body::Data(encoded.clone()));

        let headers = &mut message.headers;
        headers.append("content-encoding", coding.as_str());
        headers.append("content-length", encoded.len().to_string());

        message.decompress(1 << 20).expect("a body did not decode");

        assert!(!message.is_compressed(), "{coding} must leave no Content-Encoding behind");
        assert_eq!(message.compression, Some(*coding), "{coding} must say what came off the body");
        assert_eq!(message.body, Some(Body::Data(Bytes::from(body.clone()))));
        assert_eq!(message.headers.get("content-length"), Some("4096"));
    }
}

#[test]
fn a_body_in_a_coding_this_crate_does_not_implement_is_left_encoded() {
    for value in ["compress", "gzip, br"] {
        let mut message = Message::response(200, Version::V1_1);
        message.body = Some(Body::Data(Bytes::from_static(b"opaque octets")));
        message.headers.append("content-encoding", value);

        message.decompress(1 << 20).expect("an undecodable body must not fail");

        assert!(message.is_compressed(), "{value:?} must leave the body reported as coded");
        assert_eq!(message.compression, None, "{value:?} names nothing this crate took off");
        assert_eq!(message.body, Some(Body::Data(Bytes::from_static(b"opaque octets"))));
    }
}

#[test]
fn decompressing_past_the_ceiling_is_a_limit_error() {
    let encoded = Compression::Gzip.encode(&vec![0u8; 1024 * 1024]).expect("the fixture did not encode");

    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Data(encoded));
    message.headers.append("content-encoding", "gzip");

    assert!(matches!(message.decompress(1024), Err(Error::Limit(_))), "a body past the ceiling must be a limit failure");
}

#[tokio::test]
async fn a_file_body_is_opened_before_it_is_coded_and_coded_as_it_is_read() {
    let original = std::fs::read("README.md").expect("the fixture did not read");

    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::File("README.md".to_owned()));
    message.headers.append("content-length", original.len().to_string());
    message.compression = Some(Compression::Gzip);

    assert!(matches!(message.compress(None), Err(Error::Invalid(_))), "a file that has not been opened cannot be coded");
    assert!(!message.is_compressed(), "a refused coding must leave the field section alone");

    message.open_body().await.expect("the file did not open");
    message.compress(None).expect("an opened file must be marked for coding");

    // RFC 9110 §8.4: the field names the coding; the coded length is not
    // known until the body has been read, so no Content-Length may claim one.
    assert_eq!(message.headers.get("content-encoding"), Some("gzip"));
    assert!(!message.headers.contains("content-length"), "a stale Content-Length would misframe the coded body");

    // A second pass — a caller compressing before the connection does — must
    // neither drop the coding nor apply it twice.
    message.compress(None).expect("compressing again must be harmless");
    assert_eq!(message.headers.get_all("content-encoding").count(), 1);

    let reader = message.take_stream(1024).expect("the reader did not build").expect("an opened file is a stream");
    let coded = reader.collect().await.expect("the file did not read");

    let decoded = Compression::Gzip.decode(&coded, 1 << 24).expect("the coded body must be valid gzip");
    assert_eq!(&decoded[..], &original[..]);
}

#[tokio::test]
async fn a_file_body_read_into_memory_is_coded_whole() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::File("README.md".to_owned()));
    message.compression = Some(Compression::Gzip);

    message.materialize().await.expect("the file did not read");
    message.compress(None).expect("a read body did not code");

    assert!(message.is_compressed());
}

/// A connection has one role, and the two halves of it never overlap — which
/// is what lets HTTP/1 keep one queue of pending exchanges for both directions,
/// a client filling it as it sends and a server as it receives.
#[test]
fn no_role_is_both_ends_of_an_exchange() {
    for role in [Role::UserAgent, Role::Origin, Role::Proxy, Role::Gateway, Role::Tunnel] {
        assert!(!(role.is_client() && role.is_server()), "{role:?} would drive the pipeline from both ends");
    }

    assert!(Role::UserAgent.is_client() && Role::Proxy.is_client());
    assert!(Role::Origin.is_server() && Role::Gateway.is_server());
    assert!(!Role::Tunnel.is_client() && !Role::Tunnel.is_server(), "a tunnel reads no messages to pipeline");
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_url_refuses_a_target_that_would_write_a_second_request_line() {
    for text in ["http://good.test/ HTTP/1.1\r\nX-Injected: yes\r\n\r\nGET /admin", "http://good.test/a b", "http://good.test/a\rb", "http://good.test/a\nb"] {
        assert!(matches!(URL::parse(text), Err(Error::Invalid(_))), "a URL whose target carries whitespace or a control octet must not parse: {text:?}");
    }
}

#[test]
fn a_url_refuses_a_host_that_would_break_out_of_the_authority() {
    for text in ["http://a b/", "http://a\rb/", "http://a\nb/", "http://a\0b/"] {
        assert!(matches!(URL::parse(text), Err(Error::Invalid(_))), "a malformed host must not parse: {text:?}");
    }
}

#[test]
fn an_ipv6_authority_must_be_bracketed() {
    let url = URL::parse("http://[::1]:8080/").expect("a bracketed IPv6 authority did not parse");
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);

    assert!(
        matches!(URL::parse("http://::1/"), Err(Error::Invalid(_))),
        "an unbracketed IPv6 literal is not an authority, and must not be read as a host and a port"
    );

    assert!(matches!(URL::parse("http://[not hex]/"), Err(Error::Invalid(_))), "a bracketed authority that is not an IPv6 literal must not parse");
}

#[test]
fn target_and_authority_are_told_apart_by_what_they_admit() {
    assert!(URL::is_target("/a?b#c"));
    assert!(!URL::is_target(""), "a target is never empty");
    assert!(!URL::is_target("/a b"));

    assert!(URL::is_authority("[::1]:8443"), "an authority wears its brackets and its port");
    assert!(!URL::is_authority("a b"));
    assert!(!URL::is_host("[::1]"), "a host is the literal without them");
}

#[test]
fn a_field_section_keeps_its_lookups_honest_whatever_case_a_name_arrived_in() {
    let fields = vec![soyokaze::codecs::fields::HeaderField::new("Content-Length", "10"), soyokaze::codecs::fields::HeaderField::new("X-Custom", "v")];

    let headers = Headers::from_fields(fields);

    assert!(headers.contains("content-length"), "a field the section holds must be found");
    assert_eq!(headers.get("content-length"), Some("10"));
    assert_eq!(headers.get_all("content-length").collect::<Vec<_>>(), vec!["10"]);
    assert_eq!(headers.iter().collect::<Vec<_>>(), vec![("content-length", "10"), ("x-custom", "v")]);
}

#[test]
fn a_message_that_ends_at_its_field_section_says_so() {
    for status_code in [100u16, 199, 204, 304] {
        assert!(Message::response(status_code, Version::V1_1).is_bodyless(None), "a {status_code} carries no content");
    }

    assert!(
        Message::response(200, Version::V1_1).is_bodyless(Some(Method::HEAD)),
        "RFC 9112 6.3: a response to HEAD carries none either, however it is labelled"
    );

    assert!(!Message::response(200, Version::V1_1).is_bodyless(Some(Method::GET)));
    assert!(!Message::request(Method::POST, "/", Version::V1_1).is_bodyless(None), "a request is never bodyless this way");
}

#[test]
fn asking_for_more_room_than_a_section_could_hold_is_not_an_allocation() {
    let headers = Headers::with_capacity(usize::MAX);

    assert!(headers.is_empty(), "room is an optimisation, so an outsized ask is taken as the ceiling");
}

#[test]
fn a_dotted_quad_with_a_root_dot_is_an_address() {
    assert_eq!(URL::parse("http://1.2.3.4./").map(|url| url.host).ok().as_deref(), Some("1.2.3.4."));
    assert!(URL::parse("http://127.1./").is_err());
}

#[test]
fn a_host_percent_sign_must_begin_a_percent_encoding() {
    // RFC 3986 §2.1 and §3.2.2: pct-encoded = "%" HEXDIG HEXDIG.
    assert!(URL::is_host("ex%41mple.test"));
    assert!(URL::is_host("ex%4fmple.test"), "§2.1: either case of hex digit is a percent-encoding");
    assert!(!URL::is_host("ex%mple.test"));
    assert!(!URL::is_host("example.test%4"));
    assert!(!URL::is_host("example.test%"));
    assert!(!URL::is_host("ex%zzmple.test"));
    assert!(URL::parse("http://ex%zzmple.test/").is_err());
}

#[test]
fn an_authority_to_send_is_a_host_and_an_optional_port() {
    // RFC 3986 §3.2, without the userinfo RFC 9110 §4.2.4, RFC 9113 §8.3.1
    // and RFC 9114 §4.3.1 forbid: host [ ":" port ], port = *DIGIT.
    assert!(URL::is_authority("example.test"));
    assert!(URL::is_authority("example.test:8080"));
    assert!(URL::is_authority("192.0.2.1:80"));
    assert!(URL::is_authority("[2001:db8::1]:443"));

    assert!(!URL::is_authority(""), "a host is required");
    assert!(!URL::is_authority(":80"), "a host is required");
    assert!(!URL::is_authority("user@example.test"), "userinfo is not sent");
    assert!(!URL::is_authority("example.test/path"));
    assert!(!URL::is_authority("example.test?q"));
    assert!(!URL::is_authority("example.test#f"));
    assert!(!URL::is_authority("example.test:http"), "a port is digits");
    assert!(!URL::is_authority("[2001:db8::1"), "an IP-literal is closed");
    assert!(!URL::is_authority("ex%zzmple.test"));
    // One reading for every version: an IP literal is an IPv6 address alone,
    // as an HTTP/1.1 Host field is read, so neither IPvFuture nor a zone
    // reaches an `:authority` that HTTP/1.1 would have refused.
    assert!(!URL::is_authority("[v1.x]"), "IPvFuture names nothing this crate can reach");
    assert!(!URL::is_authority("[fe80::1%25eth0]"), "a zone means nothing to another host");
}

#[test]
fn a_message_with_a_method_and_no_target_is_not_a_request() {
    // RFC 9110 §7.1: every request names a target.
    let mut message = Message::request(Method::GET, "/", Version::V1_1);
    message.target = None;

    assert!(Request::try_from(message).is_err());
}

#[test]
fn any_number_of_empty_pieces_costs_no_stack() {
    // An empty piece carries no octets, so a body made of a great many of them
    // followed by data is that data. Read on a small stack, with no
    // asynchronous runtime to cut the read short.
    let reader = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            const EMPTY: usize = 200_000;
            let (sender, stream) = soyokaze::types::BodyStream::channel(EMPTY + 1, Some(2));

            for _ in 0..EMPTY {
                sender.blocking_send(Bytes::new()).expect("the channel has room");
            }
            sender.blocking_send(Bytes::from_static(b"ok")).expect("the channel has room");
            drop(sender);

            let mut collect = std::pin::pin!(stream.collect());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match collect.as_mut().poll(&mut context) {
                std::task::Poll::Ready(read) => read.expect("the body is whole"),
                std::task::Poll::Pending => panic!("every piece was already queued"),
            }
        })
        .expect("the thread starts");

    assert_eq!(reader.join().expect("the reader did not overflow its stack"), Bytes::from_static(b"ok"));
}

/// RFC 3986 §5.4: every example reference, resolved against its base URI
/// `http://a/b/c/d;p?q`. The fragment never reaches a request target, so it
/// is dropped from what each resolves to (RFC 9110 §4.2.5).
#[test]
fn references_resolve_as_rfc_3986_says() {
    let base = soyokaze::URL::parse("http://a/b/c/d;p?q").expect("the base did not parse");

    let examples = [
        // §5.4.1, normal examples.
        ("g", "http://a:80", "/b/c/g"),
        ("./g", "http://a:80", "/b/c/g"),
        ("g/", "http://a:80", "/b/c/g/"),
        ("/g", "http://a:80", "/g"),
        ("//g", "http://g:80", "/"),
        ("?y", "http://a:80", "/b/c/d;p?y"),
        ("g?y", "http://a:80", "/b/c/g?y"),
        ("#s", "http://a:80", "/b/c/d;p?q"),
        ("g#s", "http://a:80", "/b/c/g"),
        ("g?y#s", "http://a:80", "/b/c/g?y"),
        (";x", "http://a:80", "/b/c/;x"),
        ("g;x", "http://a:80", "/b/c/g;x"),
        ("g;x?y#s", "http://a:80", "/b/c/g;x?y"),
        ("", "http://a:80", "/b/c/d;p?q"),
        (".", "http://a:80", "/b/c/"),
        ("./", "http://a:80", "/b/c/"),
        ("..", "http://a:80", "/b/"),
        ("../", "http://a:80", "/b/"),
        ("../g", "http://a:80", "/b/g"),
        ("../..", "http://a:80", "/"),
        ("../../", "http://a:80", "/"),
        ("../../g", "http://a:80", "/g"),
        // §5.4.2, abnormal examples.
        ("../../../g", "http://a:80", "/g"),
        ("../../../../g", "http://a:80", "/g"),
        ("/./g", "http://a:80", "/g"),
        ("/../g", "http://a:80", "/g"),
        ("g.", "http://a:80", "/b/c/g."),
        (".g", "http://a:80", "/b/c/.g"),
        ("g..", "http://a:80", "/b/c/g.."),
        ("..g", "http://a:80", "/b/c/..g"),
        ("./../g", "http://a:80", "/b/g"),
        ("./g/.", "http://a:80", "/b/c/g/"),
        ("g/./h", "http://a:80", "/b/c/g/h"),
        ("g/../h", "http://a:80", "/b/c/h"),
        ("g;x=1/./y", "http://a:80", "/b/c/g;x=1/y"),
        ("g;x=1/../y", "http://a:80", "/b/c/y"),
        ("g?y/./x", "http://a:80", "/b/c/g?y/./x"),
        ("g?y/../x", "http://a:80", "/b/c/g?y/../x"),
        ("g#s/./x", "http://a:80", "/b/c/g"),
        ("g#s/../x", "http://a:80", "/b/c/g"),
        // An absolute reference stands on its own, its path normalised too.
        ("https://other.example:8443/x/../y?z", "https://other.example:8443", "/y?z"),
    ];

    for (reference, origin, target) in examples {
        let resolved = base.resolve(reference).unwrap_or_else(|error| panic!("{reference:?} did not resolve: {error}"));
        assert_eq!((resolved.origin().as_str(), resolved.target.as_str()), (origin, target), "resolving {reference:?}");
    }
}

/// A reference naming a scheme this crate cannot dial — `g:h` in RFC 3986
/// §5.4.1, or the `http:g` §5.4.2 leaves to the parser — is refused rather
/// than read as something else, and so is one that could not be sent.
#[test]
fn references_that_cannot_be_dialled_are_refused() {
    let base = soyokaze::URL::parse("http://a/b/c/d;p?q").expect("the base did not parse");

    for reference in ["g:h", "http:g", "ftp://a/b", "javascript:alert(1)", "/a b", "/a\r\nb", "//", "http://[::1"] {
        assert!(base.resolve(reference).is_err(), "{reference:?} resolved");
    }
}

/// RFC 6454 §4: an origin is the scheme, host and port, the port given even
/// where the scheme implies it.
#[test]
fn an_origin_is_scheme_host_and_port() {
    let origin = |url: &str| soyokaze::URL::parse(url).expect("the url did not parse").origin();

    assert_eq!(origin("https://Example.com/a?b"), "https://example.com:443");
    assert_eq!(origin("https://example.com:443/"), origin("https://example.com/"));
    assert_ne!(origin("http://example.com/"), origin("https://example.com/"));
    assert_ne!(origin("https://example.com:8443/"), origin("https://example.com/"));
    assert_eq!(origin("http://[::1]:8080/"), "http://[::1]:8080");
}

/// A server holds the bodies it receives to a rate floor by default, which
/// is what keeps a slow sender from holding a connection open on a trickle;
/// a client holds none, since a response streamed as it is produced (server
/// events, generated text) is slow by design.
#[test]
fn a_server_holds_bodies_to_a_rate_floor_by_default_and_a_client_does_not() {
    let server = soyokaze::ServerLimits::default();
    assert!(server.message.min_body_rate > 0, "a server has no floor by default");
    assert!(server.message.body_rate_grace > 0.0, "a server floor has no grace by default");

    let client = soyokaze::ClientLimits::default();
    assert_eq!(client.message.min_body_rate, 0, "a client cuts off a response streamed slowly by default");
}

/// What a body may decode to is no more than what it may arrive as, so the
/// default does not let a small compressed body outgrow the plain limit.
#[test]
fn the_decoded_body_ceiling_is_no_larger_than_the_received_one_by_default() {
    for message in [soyokaze::ServerLimits::default().message, soyokaze::ClientLimits::default().message] {
        assert!(message.max_decompressed_body_size > 0);
        assert!(message.max_decompressed_body_size <= message.max_message_body_size);
    }
}

/// RFC 9110 §4.2 and RFC 9112 §3.2: the path and query of each target form,
/// with a fragment (which is never part of a target, but may be in a URL a
/// request is built from) left out of both.
#[test]
fn a_target_splits_into_its_path_and_query() {
    assert_eq!(URL::target_path("/a/b?c=1"), "/a/b");
    assert_eq!(URL::target_query("/a/b?c=1"), Some("c=1"));
    assert_eq!(URL::target_path("/a%2Fb"), "/a%2Fb", "nothing is percent-decoded");
    assert_eq!(URL::target_query("/a"), None);
    assert_eq!(URL::target_query("/a?"), Some(""));
    assert_eq!(URL::target_path("https://h.test"), "/");
    assert_eq!(URL::target_path("https://h.test/x?y#z"), "/x");
    assert_eq!(URL::target_query("https://h.test/x?y#z"), Some("y"));
    assert_eq!(URL::target_path("*"), "*");
    assert_eq!(URL::target_path("h.test:443"), "");
}

/// Query parameters added to a request read back as they were given.
#[test]
fn parameters_added_to_a_request_read_back() {
    let mut request = Request::new(Method::GET, "/search?page=2").with_params(&[("q", "a b&c")]);
    request.add_params(&[("q", "second")]);

    assert_eq!(request.path(), "/search");
    assert_eq!(request.query(), Some("page=2&q=a+b%26c&q=second"));
    assert_eq!(request.param("q").as_deref(), Some("a b&c"), "the first of a repeated name");
    assert_eq!(request.params().len(), 3);
}

/// RFC 9110 §5.5: a field value may carry obs-text (%x80-FF), which a
/// recipient SHOULD treat as opaque. The bytes accessors give every value as
/// it was set; the string accessors never alter one, and so read only values
/// that are UTF-8.
#[test]
fn a_section_keeps_each_value_as_its_octets() {
    let mut headers = Headers::new();
    headers.append("x-opaque", &b"caf\xe9"[..]);
    headers.append("x-opaque", "caf\u{e9}");
    headers.append("x-opaque", b"\xff".to_vec());

    assert!(headers.contains("x-opaque"));
    assert_eq!(headers.get_bytes("x-opaque"), Some(&b"caf\xe9"[..]));
    assert_eq!(headers.get("x-opaque"), None, "the first value is not UTF-8, and a later one must not stand in for it");
    assert_eq!(headers.first("x-opaque").map(|value| value.as_bytes()), Some(&b"caf\xe9"[..]));

    let all: Vec<&[u8]> = headers.get_all_bytes("x-opaque").collect();
    assert_eq!(all, [&b"caf\xe9"[..], b"caf\xc3\xa9", b"\xff"]);
    assert_eq!(headers.get_all("x-opaque").collect::<Vec<_>>(), ["caf\u{e9}"], "only the UTF-8 value has a string view");
    assert!(headers.get_all_utf8("x-opaque").is_none(), "one value is not UTF-8, so the list as a whole is not");

    assert_eq!(headers.iter_bytes().count(), 3);
    assert_eq!(headers.iter().count(), 1);

    headers.set("x-opaque", "plain");
    assert_eq!(headers.get("x-opaque"), Some("plain"));
    assert_eq!(headers.get_all_utf8("x-opaque").map(|values| values.collect::<Vec<_>>()), Some(vec!["plain"]));
}

#[test]
fn two_sections_differing_in_one_octet_differ() {
    let mut left = Headers::new();
    left.append("x-v", &b"\xff"[..]);
    let mut right = Headers::new();
    right.append("x-v", &b"\xfe"[..]);

    assert_ne!(left, right, "values once replaced by the same U+FFFD must stay apart");
}

/// What [`Limits::compact`] and the presets built on it promise: less memory
/// than the defaults, never more, and nothing a peer that keeps to the RFCs
/// is refused for.
mod compact {
    use soyokaze::codecs::compression::EncoderSettings;
    use soyokaze::{ClientConfig, ClientLimits, Limits, PoolLimits, ServerConfig, ServerLimits};

    #[test]
    fn no_ceiling_that_holds_memory_is_raised() {
        let (compact, default) = (Limits::compact(), Limits::default());

        let sizes = |limits: &Limits| {
            [
                limits.max_message_size,
                limits.max_message_body_size,
                limits.max_decompressed_body_size,
                limits.max_headers_size,
                limits.read_chunk_size,
                limits.stream_chunk_size,
                limits.idle_capacity,
                limits.inline_body_size,
                limits.max_connection_buffer_size,
                limits.max_encoder_table_size,
                limits.output_high_water,
                u64::from(limits.max_pending_handshakes),
                u64::from(limits.max_concurrent_streams),
                u64::from(limits.max_outstanding_sections),
                u64::from(limits.tunnel_backlog),
                u64::from(limits.command_backlog),
                u64::from(limits.brotli_window),
                u64::from(limits.brotli_quality),
            ]
        };

        for (index, (small, large)) in sizes(&compact).into_iter().zip(sizes(&default)).enumerate() {
            assert!(small <= large, "ceiling {index} is raised: {small} > {large}");
        }
        assert!(compact.zstd_level <= default.zstd_level);
        assert_eq!(compact.encoder(), EncoderSettings::compact());
    }

    /// RFC 9112 §2.3 and RFC 9110 §5.4 leave the size of a request line and a
    /// field section to the recipient, but RFC 9110 §4.1 has every recipient
    /// take at least 8000 octets of URI; RFC 6265 §6.1 has a user agent keep
    /// at least 3000 cookies and 50 per domain; RFC 9113 §6.5.2 starts the
    /// HPACK table at 4096 octets; RFC 8446 §5.1 lets a TLS record carry 2^14.
    #[test]
    fn what_the_rfcs_ask_a_recipient_to_take_is_still_taken() {
        let limits = Limits::compact();

        assert!(limits.max_start_line_size >= 8000);
        assert!(limits.max_headers_size >= 8000);
        assert!(limits.max_cookies >= 3000 && limits.max_cookies_per_domain >= 50);
        assert!(limits.max_encoder_table_size >= 4096);
        assert!(limits.stream_chunk_size >= 1 << 14);
        assert!(limits.max_concurrent_streams > 0, "a server that allows no stream serves nothing");
    }

    #[test]
    fn the_presets_are_built_on_the_compact_limits() {
        assert_eq!(ServerLimits::compact().message, Limits::compact());
        assert_eq!(ServerConfig::compact().limits.message, Limits::compact());
        assert!(ServerLimits::compact().max_connections <= ServerLimits::default().max_connections);
        assert!(ServerLimits::compact().backlog <= ServerLimits::default().backlog);

        let client = ClientLimits::compact();
        assert_eq!(client.message, Limits { min_body_rate: 0, ..Limits::compact() }, "a client keeps no floor on how fast a body arrives");
        assert_eq!(ClientConfig::compact().limits.message, client.message);

        let (pool, default) = (PoolLimits::compact(), PoolLimits::default());
        assert!(pool.per_origin <= default.per_origin && pool.total <= default.total && pool.per_origin > 0);
        assert_eq!(ClientConfig::compact().pool.total, pool.total);
    }
}

#[test]
fn a_coded_response_does_not_keep_the_validator_and_ranges_of_the_uncoded_one() {
    // RFC 9110 §8.8.1: a strong validator changes whenever the content does,
    // and §8.8.3 marks a weak one W/. §14.3: Accept-Ranges speaks of the
    // representation being sent. A client that kept a strong tag could resume
    // the coded body with a range of the uncoded one (§13.1.5).
    let coded = |tag: &str| {
        let mut response = Message::response(200, Version::V1_1);
        response.headers.append("etag", tag);
        response.headers.append("accept-ranges", "bytes");
        response.body = Some(Body::Text("a".repeat(1000)));
        response.compression = Some(Compression::Auto);
        response
    };

    for (tag, weak) in [("\"a1\"", "W/\"a1\""), ("W/\"a1\"", "W/\"a1\"")] {
        let mut response = coded(tag);
        response.compress(Some(Compression::Gzip)).expect("compressing did not run");
        assert_eq!(response.headers.get_all("etag").collect::<Vec<_>>(), [weak]);
        assert!(!response.headers.contains("accept-ranges"));

        // Sent as it is, it keeps both.
        let mut response = coded(tag);
        response.compress(None).expect("compressing did not run");
        assert_eq!(response.headers.get("etag"), Some(tag));
        assert_eq!(response.headers.get("accept-ranges"), Some("bytes"));
    }
}

/// RFC 9110 §12.5.5: `Vary` names what the choice depended on, and an answer
/// left uncoded because of `Accept-Encoding` depended on it as much as a
/// coded one. A cache told nothing would serve it to everyone.
#[test]
fn a_response_left_uncoded_by_accept_encoding_still_varies_on_it() {
    let mut message = Message::response(200, Version::V1_1);
    message.body = Some(Body::Text("text".repeat(100)));
    message.compression = Some(Compression::Auto);
    message.compress(None).expect("compress");
    assert!(!message.headers.contains("content-encoding"));
    assert_eq!(message.headers.get("vary"), Some("Accept-Encoding"));

    // Nothing was negotiated for a request, or for a response with no body.
    let mut request = Message::request(Method::POST, "/", Version::V1_1);
    request.body = Some(Body::Text("text".into()));
    request.compression = Some(Compression::Auto);
    request.compress(None).expect("compress");
    assert!(!request.headers.contains("vary"));
}

/// RFC 9110 §8.4: a body with a `Content-Encoding` is not the form until the
/// coding is undone, so it is refused rather than read as one odd field.
#[tokio::test]
async fn a_coded_body_is_not_read_as_a_form() {
    let limits = soyokaze::multipart::MultipartLimits::default();
    let mut request = Request::new(Method::POST, "/");
    request.headers.append("content-type", "application/x-www-form-urlencoded");
    request.headers.append("content-encoding", "gzip");
    request.body = Some(Body::Data(Compression::Gzip.encode(b"a=1").expect("encode")));
    assert!(matches!(request.form(&limits).await, Err(Error::Protocol(_))));

    let mut plain = Request::new(Method::POST, "/");
    plain.headers.append("content-type", "application/x-www-form-urlencoded");
    plain.headers.append("content-encoding", "identity");
    plain.body = Some(Body::Text("a=1".into()));
    assert_eq!(plain.form(&limits).await.expect("form").fields.len(), 1);
}

/// RFC 2046 §5.1.1: `body-part := MIME-part-headers [CRLF *OCTET]` and
/// `delimiter := CRLF "--" boundary`, so a part without content may be
/// followed by its delimiter at once. However the octets are cut up.
#[test]
fn a_delimiter_right_after_a_parts_fields_ends_an_empty_part() {
    use soyokaze::multipart::{FormReader, MultipartLimits};

    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n\r\n--b--\r\n";
    for piece in [1, 2, 3, 7, body.len()] {
        let mut reader = FormReader::new("b", MultipartLimits::default()).expect("reader");
        for chunk in body.chunks(piece) {
            reader.push(chunk).expect("push");
        }
        let form = reader.finish().expect("finish");
        let fields: Vec<(&str, &[u8])> = form.fields.iter().map(|field| (field.name.as_str(), &field.value[..])).collect();
        assert_eq!(fields, [("a", &b""[..]), ("admin", b"1"), ("c", b"")], "in pieces of {piece}");
    }
}

/// A parameter with no `=`, and what follows a closing quote, belong to no
/// other parameter. A name in another charset (RFC 7578 §5.1) is still one.
#[test]
fn a_malformed_parameter_does_not_swallow_the_next() {
    use soyokaze::multipart::{Form, MultipartParser, Parameters};

    assert_eq!(Parameters::find("form-data; foo; name=\"a\"", "name").as_deref(), Some("a"));
    assert_eq!(Parameters::find("form-data; name=\"a\"b; filename=\"x\"", "filename").as_deref(), Some("x"));
    assert_eq!(Parameters::find("form-data; foo", "foo"), None);
    assert_eq!(MultipartParser::boundary("multipart/form-data; foo; boundary=x", "form-data").as_deref(), Some("x"));

    let mut headers = Headers::new();
    headers.append("content-disposition", &b"form-data; name=\"f\"; filename=\"\x83\x65.txt\""[..]);
    let field = Form::field(&headers).expect("a file name in Shift_JIS was refused");
    assert_eq!((field.name.as_str(), field.filename.is_some()), ("f", true));
}

/// RFC 9110 §7.2: a user agent SHOULD send `Host` as the first field.
#[test]
fn a_host_the_client_adds_comes_first() {
    let mut request = Message::request(Method::GET, "/", Version::V1_1);
    request.headers.append("accept", "text/html");
    request.finalize_request(Some("example.test"));
    assert_eq!(request.headers.iter().next(), Some(("host", "example.test")));
    assert_eq!(request.headers.get("host"), Some("example.test"));
}
