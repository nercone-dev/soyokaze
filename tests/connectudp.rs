//! Capsules, HTTP Datagrams and proxying UDP (RFC 9297, RFC 9298).

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use soyokaze::capsule::{Capsule, CapsuleProtocol, CapsuleReader};
use soyokaze::codecs::varint::Varint;
use soyokaze::connectudp::{ConnectUDP, UDPForwarder, UDPProxyPolicy, UDPProxyRequest, UDPProxySession, UDPTarget, UDPTemplate};
use soyokaze::datagram::HTTPDatagrams;
use soyokaze::forwarded::IPNetwork;
use soyokaze::tls::Identity;
use soyokaze::tunnel::Tunnel;
use soyokaze::types::{Headers, Limits, Message, Method, Port, Request, Response, Version};
use soyokaze::{Client, ClientConfig, Error, Handler, Server, ServerConfig};

// ----------------------------------------------------------------- capsules

/// RFC 9297 §3.2: a capsule is a type, a length and a value, the first two
/// variable-length integers.
#[test]
fn a_capsule_is_a_type_a_length_and_a_value() {
    let capsule = Capsule { kind: 0x1234, value: Bytes::from_static(b"value") };
    let encoded = capsule.encode().expect("the capsule did not encode");

    let mut expected = BytesMut::new();
    Varint::encode(&mut expected, 0x1234);
    Varint::encode(&mut expected, 5);
    expected.extend_from_slice(b"value");
    assert_eq!(encoded, expected.to_vec());
    assert_eq!(capsule.len(), encoded.len());
}

/// RFC 9297 §3.5: the DATAGRAM capsule is type 0x00 and carries the payload
/// as its value.
#[test]
fn a_datagram_capsule_is_type_zero() {
    assert_eq!(Capsule::DATAGRAM, 0);
    assert_eq!(Capsule::datagram(Bytes::from_static(b"x")).encode().expect("no capsule"), vec![0x00, 0x01, b'x']);
    assert_eq!(Capsule::datagram(Bytes::new()).encode().expect("no capsule"), vec![0x00, 0x00], "an empty datagram is a capsule still");
}

#[test]
fn a_capsule_past_what_a_varint_holds_is_refused() {
    let capsule = Capsule { kind: Varint::MAXIMUM + 1, value: Bytes::new() };
    assert!(matches!(capsule.encode(), Err(Error::Invalid(_))));
}

/// A reader takes capsules however the stream splits them.
#[test]
fn capsules_are_read_however_the_stream_splits_them() {
    let capsules = [Capsule::datagram(Bytes::from_static(b"one")), Capsule { kind: 0x2a, value: Bytes::from(vec![7; 300]) }, Capsule::datagram(Bytes::new())];
    let wire: Vec<u8> = capsules.iter().flat_map(|capsule| capsule.encode().expect("no capsule")).collect();

    for step in [1, 2, 3, 7, wire.len()] {
        let mut reader = CapsuleReader::new(1024);
        let mut read = Vec::new();
        for piece in wire.chunks(step) {
            reader.feed(piece);
            while let Some(capsule) = reader.next_capsule().expect("a capsule was refused") {
                read.push(capsule);
            }
        }
        assert_eq!(read, capsules, "in pieces of {step}");
        assert!(reader.finish().is_ok());
    }
}

/// A capsule longer than the reader holds is refused as soon as its length
/// says so, before its value has been buffered. RFC 9297 §3.2: an endpoint
/// skips a capsule it has no use for and reads on, and §3.5 has it do so
/// without buffering, so the value is dropped as it arrives.
#[test]
fn a_capsule_past_the_ceiling_is_refused_from_its_length_and_skipped() {
    let mut reader = CapsuleReader::new(64);
    let mut head = BytesMut::new();
    Varint::encode(&mut head, 0);
    Varint::encode(&mut head, 1_000_000);
    reader.feed(&head);
    assert!(matches!(reader.next_capsule(), Err(Error::Limit(_))));
    assert!(matches!(reader.next_capsule(), Ok(None)), "it is reported once");

    for _ in 0..1000 {
        reader.feed(&[7; 999]);
        assert!(matches!(reader.next_capsule(), Ok(None)));
        assert_eq!(reader.buffered(), 0);
    }
    assert!(reader.finish().is_err(), "a stream that ends here ends inside a capsule (§3.3)");

    // The last of its value, and the next capsule in the same piece.
    let mut rest = vec![7; 1000];
    rest.extend(Capsule::datagram(Bytes::from_static(b"next")).encode().expect("no capsule"));
    reader.feed(&rest);
    assert_eq!(reader.next_capsule().expect("the next capsule was refused"), Some(Capsule::datagram(Bytes::from_static(b"next"))));
    assert!(reader.finish().is_ok());
}

/// RFC 9297 §3.3: a stream that ends inside a capsule is malformed.
#[test]
fn a_stream_that_ends_inside_a_capsule_is_malformed() {
    let mut reader = CapsuleReader::new(64);
    reader.feed(&[0x00, 0x05, b'a']);
    assert!(matches!(reader.next_capsule(), Ok(None)));
    assert!(matches!(reader.finish(), Err(Error::Protocol(_))));
}

/// RFC 9297 §3.4: Capsule-Protocol is a Structured Fields Boolean item;
/// true means the protocol is in use, parameters are ignored, and a value
/// that is not a Boolean, or does not parse, is as if absent.
#[test]
fn capsule_protocol_is_a_boolean() {
    let with = |values: &[&str]| {
        let mut headers = Headers::new();
        for value in values {
            headers.append("capsule-protocol", *value);
        }
        CapsuleProtocol::present(&headers)
    };

    assert!(with(&["?1"]));
    assert!(with(&["?1;a=1"]));
    assert!(!with(&["?0"]));
    assert!(!with(&["1"]));
    assert!(!with(&["true"]));
    assert!(!with(&["?1, ?1"]), "a list is not an item");
    assert!(!with(&[]));

    let mut headers = Headers::new();
    CapsuleProtocol::announce(&mut headers);
    assert_eq!(headers.get("capsule-protocol"), Some("?1"));
}

/// RFC 9297 §3.2: the Capsule Protocol MUST NOT be used with messages that
/// carry Content-Length, Content-Type or Transfer-Encoding, nor with a
/// response of 204, 205 or 206; a receiver treats one as malformed.
#[test]
fn a_message_that_may_not_start_the_capsule_protocol_is_malformed() {
    for name in ["content-length", "content-type", "transfer-encoding"] {
        let mut message = Message::response(200, Version::V2_0);
        message.headers.set(name, if name == "content-length" { "0" } else { "x" });
        assert!(matches!(CapsuleProtocol::check(&message), Err(Error::Protocol(_))), "{name}");
    }
    for status in [204, 205, 206] {
        assert!(matches!(CapsuleProtocol::check(&Message::response(status, Version::V3_0)), Err(Error::Protocol(_))), "{status}");
    }
    for status in [200, 201, 202, 203, 207, 299] {
        assert!(CapsuleProtocol::check(&Message::response(status, Version::V3_0)).is_ok(), "{status}");
    }
}

// ------------------------------------------------------------------ tunnels

/// RFC 9110 §7.8 over HTTP/1.1; RFC 8441 §4 and RFC 9220 §3 above it.
#[test]
fn a_tunnel_is_asked_for_as_each_version_asks() {
    let upgrade = Tunnel::request("connect-udp", "proxy.test", "/udp", Version::V1_1).expect("no request");
    assert_eq!(upgrade.method, Some(Method::GET));
    assert!(Tunnel::token_present(&upgrade.headers, "connection", "upgrade"));
    assert_eq!(upgrade.headers.get("upgrade"), Some("connect-udp"));
    assert_eq!(Tunnel::requested(&upgrade), Some("connect-udp"));

    for version in [Version::V2_0, Version::V3_0] {
        let connect = Tunnel::request("connect-udp", "proxy.test", "/udp", version).expect("no request");
        assert_eq!(connect.method, Some(Method::CONNECT), "{version}");
        assert_eq!(connect.headers.get(":protocol"), Some("connect-udp"), "{version}");
        assert_eq!(Tunnel::requested(&connect), Some("connect-udp"), "{version}");
    }

    assert!(matches!(Tunnel::request("connect-udp", "proxy.test", "/udp", Version::V1_0), Err(Error::Version(_))), "HTTP/1.0 has no upgrade");
    assert!(matches!(Tunnel::request("not a token", "proxy.test", "/udp", Version::V1_1), Err(Error::Invalid(_))));
}

/// RFC 9110 §7.8: 101 with the protocol in Upgrade over HTTP/1.1; a 2xx
/// over HTTP/2 and HTTP/3. Anything else does not open the tunnel.
#[test]
fn only_the_answer_each_version_requires_opens_a_tunnel() {
    let upgrade = Tunnel::request("connect-udp", "proxy.test", "/udp", Version::V1_1).expect("no request");
    let accepted = Tunnel::response(&upgrade).expect("no response");
    assert_eq!(accepted.status_code, Some(101));
    assert!(Tunnel::verify_response(&accepted, "connect-udp").is_ok());
    assert!(Tunnel::verify_response(&accepted, "websocket").is_err(), "the upgrade confirms another protocol");
    assert!(Tunnel::verify_response(&Message::response(200, Version::V1_1), "connect-udp").is_err(), "a 200 does not switch protocols");

    for version in [Version::V2_0, Version::V3_0] {
        assert!(Tunnel::verify_response(&Message::response(200, version), "connect-udp").is_ok(), "{version}");
        assert!(Tunnel::verify_response(&Message::response(204, version), "connect-udp").is_ok(), "{version}: any 2xx");
        assert!(Tunnel::verify_response(&Message::response(404, version), "connect-udp").is_err(), "{version}");
    }
}

/// RFC 9110 §7.8: Upgrade and Connection tokens are compared without regard
/// to case, among others in a list.
#[test]
fn upgrade_tokens_are_found_in_a_list_without_regard_to_case() {
    let mut headers = Headers::new();
    headers.append("connection", "keep-alive, UPGRADE");
    assert!(Tunnel::token_present(&headers, "connection", "upgrade"));
    assert!(!Tunnel::token_present(&headers, "connection", "close"));
}

// ------------------------------------------------------------ URI templates

/// RFC 9298 §3: the default template under /.well-known/masque/.
#[test]
fn the_default_template_is_the_well_known_one() {
    assert_eq!(UDPTemplate::default().as_str(), "/.well-known/masque/udp/{target_host}/{target_port}/");
    assert_eq!(UDPTemplate::DEFAULT_PATH, "/.well-known/masque/udp/{target_host}/{target_port}/");
}

/// RFC 9298 §2: templates of each form its examples use expand, and a
/// request target matches back to the same target.
#[test]
fn templates_expand_and_match_back() {
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");
    let cases = [
        ("https://example.org/.well-known/masque/udp/{target_host}/{target_port}/", "/.well-known/masque/udp/192.0.2.6/443/"),
        ("https://proxy.example.org:4443/masque?h={target_host}&p={target_port}", "/masque?h=192.0.2.6&p=443"),
        ("https://proxy.example.org:4443/masque{?target_host,target_port}", "/masque?target_host=192.0.2.6&target_port=443"),
    ];

    for (text, path) in cases {
        let template = UDPTemplate::new(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert!(template.expand(&target).ends_with(path), "{text} expanded to {}", template.expand(&target));
        assert_eq!(template.matches(path), Some(target.clone()), "{text}");
    }
}

/// RFC 6570 §3.2.2: a simple expansion percent-encodes what is not
/// unreserved, so an IPv6 address's colons travel as %3A, and read back.
#[test]
fn an_ipv6_target_is_percent_encoded() {
    let target = UDPTarget::new("2001:db8::42", 53).expect("no target");
    let expanded = UDPTemplate::default().expand(&target);
    assert_eq!(expanded, "/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/");
    assert_eq!(UDPTemplate::default().matches(&expanded), Some(target));
}

/// RFC 9298 §2: the template MUST contain target_host and target_port, and
/// MAY contain other variables.
#[test]
fn a_template_must_name_both_variables_and_may_name_others() {
    for text in ["/udp/{target_host}/", "/udp/{target_port}/", "https://proxy.example/udp/{target_host}/", "/udp/{target_host/{target_port}"] {
        assert!(matches!(UDPTemplate::new(text), Err(Error::Invalid(_))), "{text}");
    }
    for text in ["/udp/{target_host}/{target_port}/{other}", "https://proxy.example/udp/{target_host}/{target_port}/{client}{?flow}"] {
        assert!(UDPTemplate::new(text).is_ok(), "{text}");
    }
}

/// RFC 9298 §2's requirements on the template; a client that finds one
/// broken MUST reject it.
#[test]
fn a_template_that_breaks_rfc_9298_is_refused() {
    let broken = [
        // Variables must be in the path or the query.
        "https://{target_host}.example/x/{target_port}/",
        "https://proxy.example:{target_port}/udp/{target_host}/",
        // Absolute form, with a non-empty scheme, authority and path.
        "proxy.example/udp/{target_host}/{target_port}/",
        "udp/{target_host}/{target_port}/",
        "https:///udp/{target_host}/{target_port}/",
        "https://proxy.example?h={target_host}&p={target_port}",
        "https://proxy.example",
        "1https://proxy.example/udp/{target_host}/{target_port}/",
        // ASCII 0x21 to 0x7E only.
        "https://proxy.example/udp/{target_host}/{target_port}/ x",
        "https://proxy.example/\u{fc}/{target_host}/{target_port}/",
        "https://proxy.example/udp/{target_host}/{target_port}/\t",
        // No fragment: an absolute URI has none, and "#" is forbidden.
        "https://proxy.example/udp/{target_host}/{target_port}/#frag",
        "https://proxy.example/udp/{target_host}/{target_port}/{#frag}",
        // The forbidden operators.
        "https://proxy.example/udp/{+target_host}/{target_port}/",
        "https://proxy.example/udp{.target_host}/{target_port}/",
        "https://proxy.example/udp{/target_host}/{target_port}/",
        "https://proxy.example/udp{;target_host}/{target_port}/",
        // Level 3 at most: no prefix or explode modifiers.
        "https://proxy.example/udp/{target_host:3}/{target_port}/",
        "https://proxy.example/udp/{target_host*}/{target_port}/",
        // RFC 6570's reserved operators, and malformed names.
        "https://proxy.example/udp/{=target_host}/{target_port}/",
        "https://proxy.example/udp/{target_host}/{target_port}/{a..b}",
        "https://proxy.example/udp/{target_host}/{target_port}/{}",
        "https://proxy.example/udp/{target_host}}/{target_port}/",
    ];
    for text in broken {
        assert!(matches!(UDPTemplate::new(text), Err(Error::Invalid(_))), "{text:?} was accepted");
    }

    let client = UDPTarget::new("192.0.2.6", 443).expect("no target");
    let path = UDPTemplate::default();
    assert!(!path.is_absolute());
    assert!(matches!(ConnectUDP::request(&path, "proxy.example", &client, Version::V2_0), Err(Error::Invalid(_))), "a client needs the whole URI");
}

/// RFC 6570 §3.2.1: a variable with no value is undefined and expands to
/// nothing, with no separator for it; §3.2.2 joins the values of a simple
/// expression with commas, and §3.2.9 continues a query with "&".
#[test]
fn templates_expand_as_rfc_6570_says() {
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");
    let cases = [
        ("https://p.example/udp/{target_host}/{target_port}/{client}", "https://p.example/udp/192.0.2.6/443/"),
        ("https://p.example/udp{?target_host,flow,target_port}", "https://p.example/udp?target_host=192.0.2.6&target_port=443"),
        ("https://p.example/udp{?flow}{?target_host,target_port}", "https://p.example/udp?target_host=192.0.2.6&target_port=443"),
        ("https://p.example/udp/{target_host,target_port}", "https://p.example/udp/192.0.2.6,443"),
        ("https://p.example/udp/{flow,target_host,target_port}", "https://p.example/udp/192.0.2.6,443"),
        ("https://p.example/udp?v=1{&target_host,target_port}", "https://p.example/udp?v=1&target_host=192.0.2.6&target_port=443"),
        ("https://p.example/udp?v=1{&target_host}{&target_port}", "https://p.example/udp?v=1&target_host=192.0.2.6&target_port=443"),
        ("https://p.example/udp{?target_host}{&target_port}", "https://p.example/udp?target_host=192.0.2.6&target_port=443"),
        ("https://p.example/udp{?target_host}{&flow}{&target_port}&v=1", "https://p.example/udp?target_host=192.0.2.6&target_port=443&v=1"),
        ("https://p.example/udp?h={target_host}{&target_port}", "https://p.example/udp?h=192.0.2.6&target_port=443"),
        ("https://p.example/udp?h={target_host}{&flow}&p={target_port}", "https://p.example/udp?h=192.0.2.6&p=443"),
        ("https://p.example/udp/{target_host}{?target_port}", "https://p.example/udp/192.0.2.6?target_port=443"),
    ];

    for (text, expanded) in cases {
        let template = UDPTemplate::new(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(template.expand(&target), expanded, "{text}");
        let path = &expanded["https://p.example".len()..];
        assert_eq!(template.matches(path), Some(target.clone()), "{text} did not match {path}");
    }
}

/// A port of 0 names no UDP endpoint, and a host is an address or a DNS
/// name.
#[test]
fn a_target_is_checked() {
    assert!(UDPTarget::new("example.org", 0).is_err());
    assert!(UDPTarget::new("exa mple.org", 53).is_err());
    assert!(UDPTarget::new("-bad.example", 53).is_err());
    assert!(UDPTarget::new("[2001:db8::1]", 53).is_ok(), "a bracketed IPv6 literal");
    assert_eq!(UDPTarget::new("Example.ORG", 53).expect("no target").host, "example.org");

    assert_eq!(UDPTemplate::default().matches("/.well-known/masque/udp/example.org/0/"), None);
    assert_eq!(UDPTemplate::default().matches("/.well-known/masque/udp/example.org/65536/"), None);
    assert_eq!(UDPTemplate::default().matches("/elsewhere/example.org/53/"), None);
}

/// RFC 9298 §3: the request announces the Capsule Protocol, and asks for
/// `connect-udp` as each version does.
#[test]
fn a_connect_udp_request_is_shaped_as_rfc_9298_says() {
    let template = UDPTemplate::new("https://proxy.test/masque/{target_host}/{target_port}/").expect("no template");
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");

    for version in [Version::V1_1, Version::V2_0, Version::V3_0] {
        let request = ConnectUDP::request(&template, "proxy.test", &target, version).expect("no request");
        assert_eq!(request.target.as_deref(), Some("/masque/192.0.2.6/443/"), "{version}: the path, not the whole URI");
        assert!(CapsuleProtocol::present(&request.headers), "{version}");
        assert_eq!(Tunnel::requested(&request), Some(ConnectUDP::PROTOCOL), "{version}");
        assert_eq!(ConnectUDP::verify_request(&request, &template).ok(), Some(target.clone()), "{version}");

        let response = ConnectUDP::response(&request).expect("no response");
        assert!(CapsuleProtocol::present(&response.headers), "{version}");
    }
}

/// RFC 9298 §3.3 and §3.5: a response is successful only if it meets the
/// requirements of starting the Capsule Protocol (RFC 9297 §3.2); otherwise
/// the client treats the attempt as failed.
#[test]
fn a_connect_udp_response_that_cannot_start_capsules_is_a_failure() {
    let template = UDPTemplate::new("https://proxy.test/masque/{target_host}/{target_port}/").expect("no template");
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");

    for version in [Version::V1_1, Version::V2_0, Version::V3_0] {
        let request = ConnectUDP::request(&template, "proxy.test", &target, version).expect("no request");
        let accepted = ConnectUDP::response(&request).expect("no response");
        assert!(ConnectUDP::verify_response(&accepted).is_ok(), "{version}");

        for name in ["content-length", "content-type", "transfer-encoding"] {
            let mut response = ConnectUDP::response(&request).expect("no response");
            response.headers.set(name, if name == "content-length" { "0" } else { "chunked" });
            assert!(ConnectUDP::verify_response(&response).is_err(), "{version}: {name}");
        }
    }

    for version in [Version::V2_0, Version::V3_0] {
        for status in [204, 205, 206] {
            assert!(ConnectUDP::verify_response(&Message::response(status, version)).is_err(), "{version}: {status}");
        }
        assert!(ConnectUDP::verify_response(&Message::response(404, version)).is_err(), "{version}");
    }
}

/// RFC 9298 §3 and RFC 9297 §3.2: a UDP proxying request carries no
/// content, so one with Content-Length, Content-Type or Transfer-Encoding is
/// malformed, and the proxy answers it with an error (§3.2: 400).
#[test]
fn a_connect_udp_request_with_content_is_malformed() {
    let template = UDPTemplate::new("https://proxy.test/masque/{target_host}/{target_port}/").expect("no template");
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");

    for version in [Version::V1_1, Version::V2_0, Version::V3_0] {
        for name in ["content-length", "content-type", "transfer-encoding"] {
            let mut request = ConnectUDP::request(&template, "proxy.test", &target, version).expect("no request");
            request.headers.set(name, if name == "content-length" { "5" } else { "chunked" });
            assert!(matches!(ConnectUDP::verify_request(&request, &template), Err(Error::Protocol(_))), "{version}: {name}");
        }
    }
}

// ------------------------------------------------------------------- policy

#[test]
fn the_default_policy_permits_nothing() {
    let policy = UDPProxyPolicy::default();
    for address in ["8.8.8.8", "127.0.0.1", "2001:4860:4860::8888"] {
        assert!(!policy.permits(address.parse().expect("an address")), "{address}");
    }
}

#[test]
fn an_internet_policy_holds_back_the_internal_ranges() {
    let policy = UDPProxyPolicy::internet();
    for address in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
        assert!(policy.permits(address.parse().expect("an address")), "{address}");
    }
    for address in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!policy.permits(address.parse().expect("an address")), "{address}");
        assert!(UDPProxyPolicy::internal(address.parse().expect("an address")), "{address}");
    }
}

#[test]
fn a_denied_network_wins_over_an_allowed_one() {
    let mut policy = UDPProxyPolicy::internet();
    policy.deny.push(IPNetwork::parse("8.8.8.0/24").expect("a network"));
    assert!(!policy.permits("8.8.8.8".parse().expect("an address")));
    assert!(policy.permits("8.8.4.4".parse().expect("an address")));
}

#[test]
fn an_internal_network_needs_both_allow_and_allow_internal() {
    let mut policy = UDPProxyPolicy { allow: vec![IPNetwork::parse("127.0.0.0/8").expect("a network")], ..UDPProxyPolicy::default() };
    assert!(!policy.permits("127.0.0.1".parse().expect("an address")));
    policy.allow_internal = true;
    assert!(policy.permits("127.0.0.1".parse().expect("an address")));
    assert!(!policy.permits("10.0.0.1".parse().expect("an address")), "only what allow names");
}

/// The IANA IPv4 and IPv6 Special-Purpose Address Registries' blocks that are
/// not globally reachable, and an IPv4 address carried in IPv6 judged as
/// the IPv4 address it is.
#[test]
fn the_special_purpose_blocks_are_internal() {
    let internal = [
        // IPv4.
        "192.88.99.1",
        "192.0.0.9",
        "198.18.0.1",
        "203.0.113.1",
        "240.0.0.1",
        // ::/96, IPv4-compatible, with an internal address inside.
        "::127.0.0.1",
        "::10.0.0.1",
        // ::ffff:0:0:0/96, IPv4-translated.
        "::ffff:0:127.0.0.1",
        "::ffff:0:192.168.0.1",
        // 2002::/16, 6to4, around an internal address.
        "2002:7f00:1::1",
        "2002:c0a8:101::1",
        // 100::/64 discard-only, 100:0:0:1::/64 dummy.
        "100::1",
        "100:0:0:1::1",
        // 2001::/23: Teredo, benchmarking, ORCHID, ORCHIDv2.
        "2001::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        // Documentation, NAT64 local use, SRv6, site-local.
        "2001:db8::1",
        "3fff::1",
        "3fff:fff::1",
        "64:ff9b:1::1",
        "5f00::1",
        "fec0::1",
        "feff::1",
    ];
    for address in internal {
        assert!(UDPProxyPolicy::internal(address.parse().expect("an address")), "{address}");
        assert!(!UDPProxyPolicy::internet().permits(address.parse().expect("an address")), "{address}");
    }

    let external = ["::8.8.8.8", "2002:808:808::1", "::ffff:0:8.8.8.8", "2001:200::1", "3fff:1000::1", "2620:4f:8000::1", "2606:4700:4700::1111"];
    for address in external {
        assert!(!UDPProxyPolicy::internal(address.parse().expect("an address")), "{address}");
    }
}

/// A Proxy-Status (RFC 9209 §2) names the proxy as a String or a Token and
/// carries the error as the `error` parameter.
#[test]
fn a_proxy_status_names_the_proxy_and_the_error() {
    let template = UDPTemplate::new("https://proxy.test:4443/masque/{target_host}/{target_port}/").expect("no template");
    let target = UDPTarget::new("192.0.2.6", 443).expect("no target");
    let request = ConnectUDP::request(&template, "proxy.test:4443", &target, Version::V2_0).expect("no request");

    let headers = UDPForwarder::proxy_status(&request, "destination_ip_prohibited");
    let value = headers.get("proxy-status").expect("no Proxy-Status");
    let list = soyokaze::codecs::structured::List::parse(value.as_bytes()).expect("Proxy-Status is a Structured Fields List");
    let [soyokaze::codecs::structured::Member::Item(item)] = &list.0[..] else { panic!("{value}") };
    assert!(matches!(&item.bare, soyokaze::codecs::structured::BareItem::String(name) if name == "proxy.test:4443"), "{value}");
    assert!(
        matches!(item.parameters.get("error"), Some(soyokaze::codecs::structured::BareItem::Token(error)) if error == "destination_ip_prohibited"),
        "{value}"
    );
}

/// RFC 9298 §3.1: a socket error that leaves the socket usable is passed
/// over; one that means it is not ends the relay, which closes the stream.
#[test]
fn only_errors_that_leave_the_socket_usable_are_passed_over() {
    use std::io::{Error as IOError, ErrorKind};

    for kind in [ErrorKind::ConnectionRefused, ErrorKind::HostUnreachable, ErrorKind::NetworkUnreachable, ErrorKind::WouldBlock, ErrorKind::Interrupted] {
        assert!(UDPForwarder::transient(&IOError::from(kind)), "{kind:?}");
    }
    #[cfg(target_os = "linux")]
    let message_too_long = 90;
    #[cfg(not(target_os = "linux"))]
    let message_too_long = 40;
    assert!(UDPForwarder::transient(&IOError::from_raw_os_error(message_too_long)), "EMSGSIZE drops one datagram");

    for kind in [ErrorKind::NetworkDown, ErrorKind::NotConnected, ErrorKind::BrokenPipe, ErrorKind::PermissionDenied, ErrorKind::Other] {
        assert!(!UDPForwarder::transient(&IOError::from(kind)), "{kind:?}");
    }
    assert!(!UDPForwarder::transient(&IOError::from_raw_os_error(9)), "EBADF");
}

/// RFC 9298 §3.1: the proxy MUST NOT have the IP layer fragment, and sets
/// DF on IPv4 where it can; on Linux and Apple's systems it can.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[tokio::test]
async fn a_forwarders_socket_does_not_fragment() {
    for address in ["127.0.0.1:9", "[::1]:9"] {
        let Ok(socket) = UDPForwarder::open(address.parse().expect("an address")).await else {
            continue;
        };
        assert!(UDPForwarder::unfragmented(&socket).is_ok(), "{address}");
    }
}

#[test]
fn a_forwarder_closes_an_idle_relay_by_default() {
    // RFC 9298 §3.1: a proxy SHOULD NOT close sockets after less than two
    // minutes of inactivity.
    assert!(UDPForwarder::new(UDPProxyPolicy::default()).idle_timeout >= 120.0);
    assert_eq!(UDPForwarder::default().policy, UDPProxyPolicy::default());
}

// ---------------------------------------------- a session over a byte stream

/// A UDP proxying session at one end of a pipe, and the raw other end.
async fn piped(limits: Limits) -> (UDPProxySession, tokio::io::DuplexStream) {
    let (near, far) = tokio::io::duplex(1 << 20);
    let datagrams = HTTPDatagrams::open(Box::new(near), None, None, None, &limits).await.expect("no datagrams");
    (UDPProxySession::new(datagrams, UDPTarget::new("192.0.2.1", 53).expect("no target")), far)
}

fn datagram(context: Option<u64>, payload: &[u8]) -> Vec<u8> {
    let mut value = BytesMut::new();
    if let Some(context) = context {
        Varint::encode(&mut value, context);
    }
    value.extend_from_slice(payload);
    Capsule::datagram(value.freeze()).encode().expect("no capsule")
}

async fn within<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), work).await.expect("it hung")
}

/// RFC 9298 §5: a UDP payload travels in an HTTP Datagram under Context ID
/// 0, here in a DATAGRAM capsule.
#[tokio::test]
async fn a_payload_goes_under_context_zero() {
    let (session, mut far) = piped(Limits::default()).await;
    assert!(!session.unreliable(), "a byte stream carries capsules only");

    session.send(b"hello").await.expect("the payload was not sent");
    let mut wire = vec![0; 8];
    within(far.read_exact(&mut wire)).await.expect("nothing arrived");
    assert_eq!(wire, datagram(Some(0), b"hello"));
}

/// RFC 9298 §4: payloads under any Context ID but 0 belong to extensions
/// this end has not registered, and are dropped; RFC 9297 §3.2 has unknown
/// capsule types skipped; a datagram with no Context ID at all is dropped.
#[tokio::test]
async fn only_context_zero_is_delivered() {
    let (session, mut far) = piped(Limits::default()).await;

    let mut wire = Vec::new();
    wire.extend(datagram(Some(2), b"extension"));
    wire.extend(Capsule { kind: 0x2a, value: Bytes::from_static(b"unknown") }.encode().expect("no capsule"));
    wire.extend(datagram(None, b""));
    wire.extend(datagram(Some(0), b"udp"));
    wire.extend(datagram(Some(0), b""));
    far.write_all(&wire).await.expect("the pipe broke");

    assert_eq!(within(session.receive()).await.expect("receive failed").as_deref(), Some(&b"udp"[..]));
    assert_eq!(within(session.receive()).await.expect("receive failed").as_deref(), Some(&b""[..]), "an empty UDP payload is one");
}

/// A datagram longer than Limits::max_datagram_size is dropped on arrival
/// and refused on sending.
#[tokio::test]
async fn a_datagram_past_the_limit_is_dropped_and_refused() {
    let (session, mut far) = piped(Limits { max_datagram_size: 16, ..Limits::default() }).await;

    let mut wire = datagram(Some(0), &[1; 64]);
    wire.extend(datagram(Some(0), b"short"));
    far.write_all(&wire).await.expect("the pipe broke");
    assert_eq!(within(session.receive()).await.expect("receive failed").as_deref(), Some(&b"short"[..]));

    assert!(matches!(session.send(&[1; 64]).await, Err(Error::Invalid(_))));
}

/// RFC 9297 §3.2: a capsule of an unknown type MUST be skipped, however long
/// it is, and §3.5 has a DATAGRAM too long to use discarded; what follows is
/// delivered.
#[tokio::test]
async fn a_capsule_past_the_limit_is_skipped() {
    let (session, mut far) = piped(Limits { max_capsule_size: 32, ..Limits::default() }).await;
    let mut wire = Capsule { kind: 0x1234, value: Bytes::from(vec![1; 5000]) }.encode().expect("no capsule");
    wire.extend(datagram(Some(0), &[1; 64]));
    wire.extend(datagram(Some(0), b"after"));
    far.write_all(&wire).await.expect("the pipe broke");
    assert_eq!(within(session.receive()).await.expect("receive failed").as_deref(), Some(&b"after"[..]));
}

/// RFC 9297 §3.2: a capsule is whole or the stream is malformed. A send that
/// is given up part way must not leave the next one inside its capsule.
#[tokio::test]
async fn a_send_given_up_part_way_does_not_break_the_stream() {
    let (near, mut far) = tokio::io::duplex(100);
    let datagrams = HTTPDatagrams::open(Box::new(near), None, None, None, &Limits::default()).await.expect("no datagrams");
    let session = UDPProxySession::new(datagrams, UDPTarget::new("192.0.2.1", 53).expect("no target"));

    assert!(tokio::time::timeout(Duration::from_millis(50), session.send(&[1; 500])).await.is_err(), "the pipe took it all");
    let reading = tokio::spawn(async move {
        let mut wire = Vec::new();
        far.read_to_end(&mut wire).await.expect("the pipe broke");
        wire
    });
    within(session.send(b"next")).await.expect("the next send failed");
    within(session.close()).await.expect("the session did not close");

    let mut expected = datagram(Some(0), &[1; 500]);
    expected.extend(datagram(Some(0), b"next"));
    assert_eq!(within(reading).await.expect("the reader panicked"), expected);
}

/// Aborting is for a peer that broke the rules, one that stopped reading
/// among them, so it waits for nothing the peer does.
#[tokio::test]
async fn an_abort_does_not_wait_for_a_send() {
    let (near, mut far) = tokio::io::duplex(100);
    let datagrams = std::sync::Arc::new(HTTPDatagrams::open(Box::new(near), None, None, None, &Limits::default()).await.expect("no datagrams"));

    let stuck = tokio::spawn({
        let datagrams = std::sync::Arc::clone(&datagrams);
        async move { datagrams.send(Bytes::from(vec![1; 500])).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    within(datagrams.abort()).await;
    assert!(matches!(within(stuck).await.expect("the send panicked"), Err(Error::Closed)));

    let mut rest = Vec::new();
    within(far.read_to_end(&mut rest)).await.expect("the stream was not ended");
}

/// The tunnel's end reads as None, and an end inside a capsule as malformed
/// (RFC 9297 §3.3).
#[tokio::test]
async fn the_end_of_the_tunnel_is_told_apart_from_a_cut() {
    let (session, mut far) = piped(Limits::default()).await;
    far.write_all(&datagram(Some(0), b"last")).await.expect("the pipe broke");
    far.shutdown().await.expect("the pipe did not close");
    drop(far);
    assert_eq!(within(session.receive()).await.expect("receive failed").as_deref(), Some(&b"last"[..]));
    assert!(matches!(within(session.receive()).await, Ok(None)));

    let (session, mut far) = piped(Limits::default()).await;
    far.write_all(&datagram(Some(0), b"cut")[..3]).await.expect("the pipe broke");
    far.shutdown().await.expect("the pipe did not close");
    drop(far);
    assert!(matches!(within(session.receive()).await, Err(Error::Protocol(_))));
}

/// RFC 9298 §5: no UDP payload is longer than 65,527 octets; an endpoint
/// MUST NOT send a longer one under Context ID 0.
#[tokio::test]
async fn a_payload_past_65527_octets_is_not_sent() {
    assert_eq!(ConnectUDP::MAX_PAYLOAD, 65_527);
    let (session, mut far) = piped(Limits::default()).await;

    assert!(matches!(session.send(&vec![0; 65_528]).await, Err(Error::Invalid(_))));
    assert!(matches!(session.send_or_drop(&vec![0; 65_528]).await, Err(Error::Invalid(_))));

    session.send(&vec![7; 65_527]).await.expect("the longest payload was refused");
    let mut wire = vec![0; datagram(Some(0), &vec![7; 65_527]).len()];
    within(far.read_exact(&mut wire)).await.expect("nothing arrived");
    assert_eq!(wire, datagram(Some(0), &vec![7; 65_527]));
}

/// RFC 9298 §5: an endpoint that receives a payload longer than 65,527
/// octets under Context ID 0 MUST abort the stream; over a byte stream that
/// is the end of it.
#[tokio::test]
async fn a_payload_past_65527_octets_aborts_the_stream() {
    let (session, mut far) = piped(Limits::default()).await;
    far.write_all(&datagram(Some(0), &vec![1; 65_528])).await.expect("the pipe broke");

    assert!(matches!(within(session.receive()).await, Err(Error::Protocol(_))));
    let mut rest = Vec::new();
    within(far.read_to_end(&mut rest)).await.expect("the stream was not ended");
    assert!(rest.is_empty());
}

/// An idle timeout of infinity, or one too long for a timer, waits for ever
/// rather than failing, as 0 does.
#[tokio::test]
async fn a_forwarder_with_an_endless_idle_timeout_relays() {
    let (port, echoing) = echo().await;

    for idle_timeout in [f64::INFINITY, f64::MAX, 1e300, 0.0] {
        let (session, mut far) = piped(Limits::default()).await;
        let socket = UDPForwarder::open(([127, 0, 0, 1], port).into()).await.expect("no socket");
        let forwarder = UDPForwarder { idle_timeout, ..UDPForwarder::new(UDPProxyPolicy::default()) };
        let relay = tokio::spawn(async move { forwarder.forward(&session, &socket).await });

        far.write_all(&datagram(Some(0), b"ping")).await.expect("the pipe broke");
        let mut wire = vec![0; datagram(Some(0), b"ping").len()];
        within(far.read_exact(&mut wire)).await.unwrap_or_else(|error| panic!("{idle_timeout}: {error}"));
        assert_eq!(wire, datagram(Some(0), b"ping"), "{idle_timeout}");

        far.shutdown().await.expect("the pipe did not close");
        assert!(within(relay).await.expect("the relay panicked").is_ok(), "{idle_timeout}");
    }

    echoing.abort();
}

/// RFC 9298 §3.1: an ICMP error from the target leaves the socket usable,
/// so the relay goes on; it ends only when the tunnel does.
#[tokio::test]
async fn a_refused_datagram_does_not_end_the_relay() {
    let closed = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no UDP socket");
    let port = closed.local_addr().expect("no address").port();
    drop(closed);

    let (session, mut far) = piped(Limits::default()).await;
    let socket = UDPForwarder::open(([127, 0, 0, 1], port).into()).await.expect("no socket");
    let relay = tokio::spawn(async move { UDPForwarder::new(UDPProxyPolicy::default()).forward(&session, &socket).await });

    for _ in 0..3 {
        far.write_all(&datagram(Some(0), b"anyone?")).await.expect("the pipe broke");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!relay.is_finished(), "a port unreachable ended the relay");

    far.shutdown().await.expect("the pipe did not close");
    assert!(within(relay).await.expect("the relay panicked").is_ok());
}

/// UDP has no back pressure from one direction to the other: a client that
/// writes without reading still reaches its target, however much comes back.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_does_not_read_is_still_relayed() {
    const SENT: usize = 500;

    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no UDP socket");
    let address = target.local_addr().expect("no address");
    let (near, mut far) = tokio::io::duplex(4096);
    let datagrams = HTTPDatagrams::open(Box::new(near), None, None, None, &Limits::default()).await.expect("no datagrams");
    let session = UDPProxySession::new(datagrams, UDPTarget::new("192.0.2.1", 53).expect("no target"));
    let socket = UDPForwarder::open(address).await.expect("no socket");
    let forwarder = UDPForwarder { idle_timeout: 1.0, ..UDPForwarder::new(UDPProxyPolicy::default()) };
    let relay = tokio::spawn(async move { forwarder.forward(&session, &socket).await });

    let mut buffer = [0; 2048];
    for _ in 0..SENT {
        within(far.write_all(&datagram(Some(0), &[1; 1000]))).await.expect("the relay ended");
        let (len, from) = within(target.recv_from(&mut buffer)).await.expect("nothing arrived");
        target.send_to(&buffer[..len], from).await.expect("no answer went out");
    }

    // Idle now, part way through a capsule the client never reads.
    assert!(within(relay).await.expect("the relay panicked").is_ok());
}

/// RFC 9298 §5 has a proxy discard a payload longer than it can pass on; the
/// target chooses the length, and must not end the tunnel with it.
#[tokio::test]
async fn a_payload_too_long_for_the_tunnel_is_dropped() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no UDP socket");
    let (session, mut far) = piped(Limits { max_datagram_size: 100, ..Limits::default() }).await;
    let socket = UDPForwarder::open(target.local_addr().expect("no address")).await.expect("no socket");
    let client = socket.local_addr().expect("no address");
    let relay = tokio::spawn(async move { UDPForwarder::new(UDPProxyPolicy::default()).forward(&session, &socket).await });

    target.send_to(&[1; 100], client).await.expect("nothing went out");
    target.send_to(b"short", client).await.expect("nothing went out");
    let mut wire = vec![0; datagram(Some(0), b"short").len()];
    within(far.read_exact(&mut wire)).await.expect("the tunnel ended");
    assert_eq!(wire, datagram(Some(0), b"short"));
    relay.abort();
}

/// A name may resolve to an address this host cannot reach; the next one is
/// tried. Linux does not connect to a link-local address without a scope;
/// Apple's systems connect a UDP socket to anything.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_address_no_socket_opens_to_is_passed_over() {
    let unreachable: std::net::SocketAddr = "[fe80::1]:9".parse().expect("an address");
    let reachable: std::net::SocketAddr = ([127, 0, 0, 1], 9).into();
    assert!(UDPForwarder::open_any(&[unreachable]).await.is_err());
    let socket = UDPForwarder::open_any(&[unreachable, reachable]).await.expect("the second address was not tried");
    assert_eq!(socket.peer_addr().expect("not connected"), reachable);
}

// ------------------------------------------------------------ end to end

struct Certificate {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn certificate() -> Certificate {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("no certificate");
    Certificate { der: issued.cert.der().to_vec(), key: issued.signing_key.serialize_der() }
}

/// A proxy that relays to loopback only, and answers anything else 404.
#[derive(Clone)]
struct Proxy {
    policy: UDPProxyPolicy,
    accept: bool,
}

impl Proxy {
    fn loopback() -> Self {
        Self {
            policy: UDPProxyPolicy { allow: vec![IPNetwork::parse("127.0.0.0/8").expect("a network")], deny: Vec::new(), allow_internal: true },
            accept: true,
        }
    }
}

impl Handler for Proxy {
    async fn on_request(&self, _request: Request) -> Response {
        Response::new(404)
    }

    async fn accept_udp_proxy(&self, _request: &Request) -> bool {
        self.accept
    }

    async fn on_udp_proxy(&self, proxy: UDPProxyRequest) {
        let _ = UDPForwarder::new(self.policy.clone()).serve(proxy).await;
    }
}

async fn serve(version: Version, proxy: Proxy) -> (soyokaze::ServerHandle, Client, String) {
    match version {
        Version::V3_0 => {
            let certificate = certificate();
            let server = Server::new(ServerConfig {
                versions: vec![Version::V3_0],
                identity: Some(Identity::new(vec![certificate.der.clone()], certificate.key)),
                ..ServerConfig::default()
            });
            let handle = server.serve(proxy, &[Port::QUIC(0)]).await.expect("the QUIC port did not bind");
            let port = handle.address().expect("no address").port();
            let client = Client::new(ClientConfig { versions: vec![Version::V3_0], roots: Some(vec![certificate.der]), ..ClientConfig::default() });
            (handle, client, format!("https://localhost:{port}"))
        }
        version => {
            let server = Server::new(ServerConfig { versions: vec![version], ..ServerConfig::default() });
            let handle = server.serve(proxy, &[Port::TCP(0)]).await.expect("the port did not bind");
            let port = handle.address().expect("no address").port();
            let client = Client::new(ClientConfig { versions: vec![version], secure: false, ..ClientConfig::default() });
            (handle, client, format!("http://127.0.0.1:{port}"))
        }
    }
}

/// A UDP socket on loopback that sends back whatever it receives.
async fn echo() -> (u16, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("no UDP socket");
    let port = socket.local_addr().expect("no address").port();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..len], from).await;
        }
    });
    (port, task)
}

const VERSIONS: [Version; 3] = [Version::V1_1, Version::V2_0, Version::V3_0];

/// RFC 9297 §2.1: no datagram is sent for a stream whose send side is not
/// open. Once a session has closed its side, a payload is refused rather
/// than sent, over every version, whether it would have gone in a QUIC
/// datagram or a capsule.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_after_a_session_closes_its_side() {
    let (port, echoing) = echo().await;

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Proxy::loopback()).await;
        let template = format!("{base}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
        let session = within(client.udp_proxy(&template, "127.0.0.1", port)).await.unwrap_or_else(|error| panic!("{version}: {error}"));

        session.send(b"before").await.unwrap_or_else(|error| panic!("{version}: {error}"));
        session.close().await.unwrap_or_else(|error| panic!("{version}: {error}"));
        let sent = session.send(b"after").await;
        assert!(matches!(sent, Err(Error::Closed)), "{version}: {sent:?}");

        handle.close(Some(1.0)).await;
    }
    echoing.abort();
}

/// RFC 9298: a payload sent into the tunnel reaches the target over UDP, and
/// the target's answer comes back — over every version. Over HTTP/3 a
/// payload may go in a QUIC datagram, which may be lost, so it is sent until
/// one comes back.
#[tokio::test(flavor = "multi_thread")]
async fn udp_is_relayed_through_the_proxy_on_every_version() {
    let (port, echoing) = echo().await;

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Proxy::loopback()).await;
        let template = format!("{base}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");

        let session = within(client.udp_proxy(&template, "127.0.0.1", port)).await.unwrap_or_else(|error| panic!("{version}: {error}"));
        assert_eq!(session.unreliable(), version == Version::V3_0, "{version}");
        assert_eq!(session.target().port, port);

        let mut answered = None;
        for _ in 0..20 {
            session.send(b"ping").await.unwrap_or_else(|error| panic!("{version}: {error}"));
            if let Ok(received) = tokio::time::timeout(Duration::from_millis(500), session.receive()).await {
                answered = received.unwrap_or_else(|error| panic!("{version}: {error}"));
                break;
            }
        }
        assert_eq!(answered.as_deref(), Some(&b"ping"[..]), "{version}");

        let large = vec![0x5a; 1200];
        let mut answered = None;
        for _ in 0..20 {
            session.send(&large).await.unwrap_or_else(|error| panic!("{version}: {error}"));
            if let Ok(received) = tokio::time::timeout(Duration::from_millis(500), session.receive()).await {
                answered = received.unwrap_or_else(|error| panic!("{version}: {error}"));
                break;
            }
        }
        assert_eq!(answered.as_deref(), Some(&large[..]), "{version}: a payload near a packet's size");

        let _ = session.close().await;
        handle.close(Some(1.0)).await;
    }

    echoing.abort();
}

/// The default policy permits nothing: the proxy refuses rather than relay
/// to an address it was not told it may reach.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_refuses_a_target_its_policy_does_not_permit() {
    let (port, echoing) = echo().await;

    for version in VERSIONS {
        let (handle, client, base) = serve(version, Proxy { policy: UDPProxyPolicy::default(), accept: true }).await;
        let template = format!("{base}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");

        let refused = within(client.udp_proxy(&template, "127.0.0.1", port)).await;
        assert!(refused.is_err(), "{version}: the loopback target was relayed");

        handle.close(Some(1.0)).await;
    }

    echoing.abort();
}

/// Over HTTP/2 and HTTP/3 a tunnel is one stream of a connection that carries
/// others (RFC 9113 §8.5, RFC 9114 §4.4), so refusing one ends that stream
/// alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_leaves_the_connection_open() {
    for version in [Version::V2_0, Version::V3_0] {
        let (handle, client, base) = serve(version, Proxy { policy: UDPProxyPolicy::default(), accept: true }).await;
        let port = handle.address().expect("no address").port();
        let mut connection = match version {
            Version::V3_0 => client.connect("localhost", Port::QUIC(port)).await,
            _ => client.connect("127.0.0.1", Port::TCP(port)).await,
        }
        .unwrap_or_else(|error| panic!("{version}: {error}"));

        for _ in 0..2 {
            let template = UDPTemplate::new(&format!("{base}{}", UDPTemplate::DEFAULT_PATH)).expect("no template");
            let request = ConnectUDP::request(&template, "localhost", &UDPTarget::new("192.0.2.1", 9).expect("no target"), version).expect("no request");
            let answer = within(connection.request(request, 5)).await.unwrap_or_else(|error| panic!("{version}: {error}"));
            assert_eq!(answer.status_code, Some(502), "{version}");
        }
        let answer = within(connection.request(Message::request(Method::GET, "/", version), 5)).await.unwrap_or_else(|error| panic!("{version}: {error}"));
        assert_eq!(answer.status_code, Some(404), "{version}");

        handle.close(Some(1.0)).await;
    }
}

/// A request whose path does not fit the template names no target, and is
/// answered 400; a handler that takes no UDP proxying on leaves the request
/// to on_request.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_the_proxy_cannot_read_or_will_not_take_is_refused() {
    for version in VERSIONS {
        let (handle, client, base) = serve(version, Proxy::loopback()).await;
        let elsewhere = format!("{base}/elsewhere/{{target_host}}/{{target_port}}/");
        assert!(within(client.udp_proxy(&elsewhere, "127.0.0.1", 9)).await.is_err(), "{version}");
        handle.close(Some(1.0)).await;

        let (handle, client, base) = serve(version, Proxy { accept: false, ..Proxy::loopback() }).await;
        let template = format!("{base}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
        assert!(within(client.udp_proxy(&template, "127.0.0.1", 9)).await.is_err(), "{version}");
        handle.close(Some(1.0)).await;
    }
}

/// A request for a target the policy prohibits is refused with a
/// Proxy-Status naming destination_ip_prohibited (RFC 9298 §7, RFC 9209
/// §2.3.5, which recommends 502); one with content is refused with 400
/// (RFC 9298 §3.2, RFC 9297 §3.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_says_why_in_proxy_status() {
    let (handle, _client, base) = serve(Version::V1_1, Proxy { policy: UDPProxyPolicy::default(), accept: true }).await;
    let authority = base.trim_start_matches("http://").to_owned();

    let ask = |extra: &str| {
        format!(
            "GET /.well-known/masque/udp/127.0.0.1/9/ HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n{extra}\r\n"
        )
    };

    let mut stream = tokio::net::TcpStream::connect(&authority).await.expect("no connection");
    stream.write_all(ask("").as_bytes()).await.expect("the request was not sent");
    let mut answer = Vec::new();
    within(stream.read_to_end(&mut answer)).await.expect("no answer");
    let answer = String::from_utf8_lossy(&answer).to_ascii_lowercase();
    assert!(answer.starts_with("http/1.1 502"), "{answer}");
    assert!(answer.contains("proxy-status: \"127.0.0.1:") && answer.contains(";error=destination_ip_prohibited"), "{answer}");

    let mut stream = tokio::net::TcpStream::connect(&authority).await.expect("no connection");
    stream.write_all(ask("Content-Length: 5\r\n").as_bytes()).await.expect("the request was not sent");
    stream.write_all(b"hello").await.expect("the body was not sent");
    let mut answer = Vec::new();
    within(stream.read_to_end(&mut answer)).await.expect("no answer");
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 400"), "{}", String::from_utf8_lossy(&answer));

    handle.close(Some(1.0)).await;
}
