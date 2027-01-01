//! Route options: access lists, rate limits, authentication, body limits,
//! field rules, compression, CORS and error pages, and how a route
//! inherits them from its server.

mod support;

use soyokaze::{Method, Request};
use support::Harness;

/// A server answering "ok" on `/`, with `options` as its own options table
/// and `route` as the route's.
fn site(options: &str, route: &str) -> String {
    format!(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[server.options]\n{options}\n[[server.route]]\nprefix = \"/\"\nrespond = {{ status = 200, body = \"ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok ok\" }}\n[server.route.options]\n{route}\n[[server.route]]\nexact = \"/open\"\nrespond = {{ status = 200, body = \"open\" }}\n[server.route.options]\nauth = false\naccess = false\n"
    )
}

async fn get(url: &str, fields: &[(&str, &str)]) -> soyokaze::Response {
    let mut request = Request::new(Method::GET, url);
    for (name, value) in fields {
        request.headers.append(*name, *value);
    }
    Harness::client().send(request).await.expect("a response")
}

#[test]
fn access_lists() {
    Harness::run(async {
        let soyox = Harness::start(&site("access = { deny = [\"127.0.0.0/8\"] }", "")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/"), &[]).await.status_code, 403);
        assert_eq!(get(&Harness::url(&soyox, "web", "/open"), &[]).await.status_code, 200, "`access = false` turns the server's list off");
        soyox.shutdown(Some(1.0)).await;

        let soyox = Harness::start(&site("access = { allow = [\"10.0.0.0/8\"] }", "")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/"), &[]).await.status_code, 403, "outside every allowed network");
        soyox.shutdown(Some(1.0)).await;

        let soyox = Harness::start(&site("access = { allow = [\"127.0.0.1\", \"::1\"] }", "")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/"), &[]).await.status_code, 200);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn rate_limits() {
    Harness::run(async {
        let soyox = Harness::start(&site("", "rate_limit = { rate = 0.5, burst = 2 }")).await;
        let url = Harness::url(&soyox, "web", "/");
        assert_eq!(get(&url, &[]).await.status_code, 200);
        assert_eq!(get(&url, &[]).await.status_code, 200);
        let refused = get(&url, &[]).await;
        // RFC 6585 §4.
        assert_eq!(refused.status_code, 429);
        assert_eq!(refused.headers.get("retry-after"), Some("2"));
        assert_eq!(get(&Harness::url(&soyox, "web", "/open"), &[]).await.status_code, 200, "the limit is the route's own");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn basic_authentication() {
    Harness::run(async {
        let directory = Harness::directory("auth");
        let hash = soyox::auth::PasswordHash::generate("s3cret", soyox::auth::PasswordHash::MIN_ITERATIONS).expect("hash");
        let users = directory.join("users");
        std::fs::write(&users, format!("# users\nalice:{}\n", hash.encode())).expect("users");
        let soyox = Harness::start(&site(&format!("auth = {{ realm = \"staff\", users = \"{}\" }}", users.display()), "")).await;
        let url = Harness::url(&soyox, "web", "/");

        let challenge = get(&url, &[]).await;
        // RFC 7617 §2 and RFC 9110 §11.6.1.
        assert_eq!(challenge.status_code, 401);
        assert_eq!(challenge.headers.get("www-authenticate"), Some("Basic realm=\"staff\", charset=\"UTF-8\""));

        let right = soyokaze::codecs::base64::Base64::encode(b"alice:s3cret");
        let wrong = soyokaze::codecs::base64::Base64::encode(b"alice:guess");
        let nobody = soyokaze::codecs::base64::Base64::encode(b"mallory:s3cret");
        assert_eq!(get(&url, &[("authorization", &format!("Basic {right}"))]).await.status_code, 200);
        assert_eq!(get(&url, &[("authorization", &format!("basic {right}"))]).await.status_code, 200, "the scheme is case-insensitive");
        assert_eq!(get(&url, &[("authorization", &format!("Basic {wrong}"))]).await.status_code, 401);
        assert_eq!(get(&url, &[("authorization", &format!("Basic {nobody}"))]).await.status_code, 401);
        assert_eq!(get(&url, &[("authorization", "Bearer token")]).await.status_code, 401);
        assert_eq!(get(&Harness::url(&soyox, "web", "/open"), &[]).await.status_code, 200);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn password_files_are_checked_when_loaded() {
    let directory = Harness::directory("badusers");
    let users = directory.join("users");
    std::fs::write(&users, "alice:plaintext\n").expect("users");
    let error = Harness::refuse(&site(&format!("auth = {{ users = \"{}\" }}", users.display()), ""));
    assert!(error.contains("line 1"), "{error}");
}

#[test]
fn body_size_limit() {
    Harness::run(async {
        let soyox = Harness::start(&site("max_body_size = 16", "")).await;
        let url = Harness::url(&soyox, "web", "/");
        // RFC 9110 §15.5.14.
        let response = Harness::client().post(&url, vec![0u8; 100]).await.expect("response");
        assert_eq!(response.status_code, 413);
        let response = Harness::client().post(&url, vec![0u8; 8]).await.expect("response");
        assert_eq!(response.status_code, 200);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn a_body_that_arrived_whole_is_limited_too() {
    Harness::run(async {
        let soyox = Harness::start(&site("", "max_body_size = \"4B\"")).await;
        let address = soyox.addresses("web")[0];
        // RFC 9110 §15.5.14; a chunked body declares no length (RFC 9112
        // §7.1), however soon all of it is there.
        for (body, status) in [("4\r\nfour\r\n0\r\n\r\n", 200), ("5\r\nfives\r\n0\r\n\r\n", 413)] {
            let request = format!("POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
            let answer = Harness::raw(address, request.as_bytes(), 5.0).await;
            assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{answer}");
        }
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn the_servers_options_cover_what_no_route_takes() {
    Harness::run(async {
        let text = "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[server.options]\naccess = { deny = [\"127.0.0.0/8\"] }\n[[server.route]]\nexact = \"/only\"\nmethods = [\"POST\"]\nrespond = { status = 200 }\n";
        let soyox = Harness::start(text).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/nothing"), &[]).await.status_code, 403, "not 404");
        assert_eq!(get(&Harness::url(&soyox, "web", "/only"), &[]).await.status_code, 403, "not 405");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn field_rules() {
    Harness::run(async {
        let soyox = Harness::start(&site(
            "response_headers = { set = { \"x-frame-options\" = \"DENY\" }, add = { \"x-a\" = \"1\" } }",
            "response_headers = { add = { \"x-b\" = \"2\" } }",
        ))
        .await;
        let response = get(&Harness::url(&soyox, "web", "/"), &[]).await;
        assert_eq!(response.headers.get("x-b"), Some("2"));
        assert!(response.headers.get("x-frame-options").is_none(), "a key a route sets replaces the server's whole");
        let response = get(&Harness::url(&soyox, "web", "/open"), &[]).await;
        assert_eq!(response.headers.get("x-frame-options"), Some("DENY"), "a key a route leaves out is the server's");
        assert_eq!(response.headers.get("x-a"), Some("1"));
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn compression_follows_accept_encoding_and_says_vary() {
    Harness::run(async {
        let soyox = Harness::start(&site("compression = { min_size = 16, codings = [\"gzip\", \"br\"] }", "")).await;
        let url = Harness::url(&soyox, "web", "/");

        let coded = get(&url, &[("accept-encoding", "br;q=0.5, gzip;q=0.9")]).await;
        assert_eq!(coded.compression, Some(soyokaze::Compression::Gzip), "the highest quality wins");
        // RFC 9110 §12.5.5.
        assert!(coded.headers.get_all("vary").any(|value| value.eq_ignore_ascii_case("accept-encoding")));

        let preferred = get(&url, &[("accept-encoding", "br, gzip")]).await;
        assert_eq!(preferred.compression, Some(soyokaze::Compression::Gzip), "at equal quality the configured order decides");

        let refused = get(&url, &[("accept-encoding", "gzip;q=0, br;q=0")]).await;
        assert_eq!(refused.compression, None);
        assert!(refused.headers.get_all("vary").any(|value| value.eq_ignore_ascii_case("accept-encoding")), "the identity response varies too");
        assert_eq!(Harness::text(refused).await.len(), 59);

        let short = get(&Harness::url(&soyox, "web", "/open"), &[("accept-encoding", "gzip")]).await;
        assert_eq!(short.compression, None, "bodies under min_size are sent as they are");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn cors() {
    Harness::run(async {
        let soyox =
            Harness::start(&site("cors = { origins = [\"https://app.test\"], methods = [\"GET\", \"PUT\"], headers = [\"x-token\"], max_age = 600 }", ""))
                .await;
        let url = Harness::url(&soyox, "web", "/");

        let preflight = Harness::client()
            .send(
                Request::new(Method::OPTIONS, url.as_str())
                    .with_header("origin", "https://app.test")
                    .with_header("access-control-request-method", "PUT")
                    .with_header("access-control-request-headers", "X-Token"),
            )
            .await
            .expect("response");
        assert_eq!(preflight.status_code, 204);
        assert_eq!(preflight.headers.get("access-control-allow-origin"), Some("https://app.test"));
        assert_eq!(preflight.headers.get("access-control-allow-methods"), Some("GET, PUT"));
        assert_eq!(preflight.headers.get("access-control-allow-headers"), Some("x-token"));
        assert_eq!(preflight.headers.get("access-control-max-age"), Some("600"));

        let stranger = Harness::client()
            .send(Request::new(Method::OPTIONS, url.as_str()).with_header("origin", "https://evil.test").with_header("access-control-request-method", "PUT"))
            .await
            .expect("response");
        assert!(stranger.headers.get("access-control-allow-origin").is_none());

        let actual = get(&url, &[("origin", "https://app.test")]).await;
        assert_eq!(actual.headers.get("access-control-allow-origin"), Some("https://app.test"));
        assert!(actual.headers.get_all("vary").any(|value| value.eq_ignore_ascii_case("origin")));
        soyox.shutdown(Some(1.0)).await;
    });
    let error = Harness::refuse(&site("cors = { origins = [\"*\"], credentials = true }", ""));
    assert!(error.contains("credentials"), "{error}");
}

#[test]
fn hsts_is_not_sent_over_plaintext() {
    Harness::run(async {
        let soyox = Harness::start(&site("hsts = { max_age = \"365d\", include_subdomains = true }", "")).await;
        // RFC 6797 §7.2.
        assert!(get(&Harness::url(&soyox, "web", "/"), &[]).await.headers.get("strict-transport-security").is_none());
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn error_pages_replace_soyox_own_errors() {
    Harness::run(async {
        let directory = Harness::directory("errorpages");
        let page = directory.join("404.html");
        std::fs::write(&page, "<h1>gone</h1>").expect("page");
        let text = format!(
            "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[server.options]\nerror_pages = {{ \"404\" = \"{}\" }}\n[[server.route]]\nexact = \"/x\"\nrespond = {{ status = 404, body = \"mine\" }}\n",
            page.display()
        );
        let soyox = Harness::start(&text).await;
        let missing = get(&Harness::url(&soyox, "web", "/nothing"), &[]).await;
        assert_eq!(missing.status_code, 404);
        assert_eq!(missing.headers.get("content-type"), Some("text/html"));
        assert_eq!(Harness::text(missing).await, "<h1>gone</h1>");
        assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/x"), &[]).await).await, "mine", "a configured response keeps its body");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn preflights_reach_routes_that_list_their_methods() {
    Harness::run(async {
        let text = "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\nexact = \"/api\"\nmethods = [\"PUT\"]\nrespond = { status = 200 }\n[server.route.options]\ncors = { origins = [\"https://app.test\"], methods = [\"PUT\"] }\n";
        let soyox = Harness::start(text).await;
        let preflight = Harness::client()
            .send(
                Request::new(Method::OPTIONS, Harness::url(&soyox, "web", "/api"))
                    .with_header("origin", "https://app.test")
                    .with_header("access-control-request-method", "PUT"),
            )
            .await
            .expect("response");
        assert_eq!(preflight.status_code, 204);
        assert_eq!(preflight.headers.get("access-control-allow-methods"), Some("PUT"));
        soyox.shutdown(Some(1.0)).await;
    });
}
