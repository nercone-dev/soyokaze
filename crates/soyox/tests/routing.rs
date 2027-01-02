//! Virtual hosts, route precedence, redirects and fixed responses, and the
//! checks a configuration goes through when it is loaded.

mod support;

use soyokaze::{Method, Request};
use support::Harness;

/// A server whose routes answer with their own names.
const ROUTES: &str = r#"
[[listener]]
name = "web"
protocol = "http"
address = "127.0.0.1:0"

[[server]]
names = ["example.com"]

[[server.route]]
prefix = "/"
respond = { status = 200, body = "prefix-root" }

[[server.route]]
prefix = "/static/"
respond = { status = 200, body = "prefix-static" }

[[server.route]]
prefix = "/static/deep/"
respond = { status = 200, body = "prefix-deep" }

[[server.route]]
glob = "/static/*.css"
respond = { status = 200, body = "glob-css" }

[[server.route]]
glob = "/static/**"
respond = { status = 200, body = "glob-any" }

[[server.route]]
exact = "/static/site.css"
respond = { status = 200, body = "exact" }

[[server.route]]
exact = "/only-post"
methods = ["POST"]
respond = { status = 200, body = "post" }

[[server.route]]
exact = "/only-get"
methods = ["GET"]
respond = { status = 200, body = "get" }

[[server.route]]
exact = "/beta"
header_equals = { "x-beta" = "1" }
respond = { status = 200, body = "beta" }

[[server.route]]
exact = "/beta"
respond = { status = 200, body = "stable" }

[[server.route]]
exact = "/go"
redirect = { status = 308, to = "https://$host$request_uri" }

[[server.route]]
exact = "/teapot"
respond = { status = 418, body = "short and stout", headers = { "x-kind" = "teapot" } }

[[server]]
names = ["*.example.net"]

[[server.route]]
prefix = "/"
respond = { status = 200, body = "wildcard" }

[[server]]
names = ["a.example.net"]

[[server.route]]
prefix = "/"
respond = { status = 200, body = "exact-host" }
"#;

/// GETs `path` with `Host: host` and returns the status and body.
async fn fetch(url: &str, host: &str) -> (u16, String) {
    let request = Request::new(Method::GET, url).with_header("host", host);
    let response = Harness::client().send(request).await.expect("a response");
    (response.status_code, Harness::text(response).await)
}

#[test]
fn exact_beats_glob_beats_longest_prefix() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let url = |path: &str| Harness::url(&soyox, "web", path);
        assert_eq!(fetch(&url("/static/site.css"), "example.com").await.1, "exact");
        assert_eq!(fetch(&url("/static/other.css"), "example.com").await.1, "glob-css", "the first glob written wins among globs");
        assert_eq!(fetch(&url("/static/a/b.css"), "example.com").await.1, "glob-any", "`*` does not cross `/`, `**` does");
        assert_eq!(fetch(&url("/static/deep/x.txt"), "example.com").await.1, "glob-any", "a glob ranks above every prefix");
        assert_eq!(fetch(&url("/elsewhere"), "example.com").await.1, "prefix-root");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn longest_prefix_wins_whatever_the_order() {
    Harness::run(async {
        let text = r#"
[[listener]]
name = "web"
protocol = "http"
address = "127.0.0.1:0"
[[server]]
default = true
[[server.route]]
prefix = "/a/b/"
respond = { status = 200, body = "long" }
[[server.route]]
prefix = "/a/"
respond = { status = 200, body = "short" }
"#;
        let soyox = Harness::start(text).await;
        assert_eq!(fetch(&Harness::url(&soyox, "web", "/a/b/c"), "x").await.1, "long");
        assert_eq!(fetch(&Harness::url(&soyox, "web", "/a/c"), "x").await.1, "short");
        assert_eq!(fetch(&Harness::url(&soyox, "web", "/z"), "x").await.0, 404);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn routing_uses_the_decoded_normalized_path() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let url = |path: &str| Harness::url(&soyox, "web", path);
        // RFC 3986 §2.1 and §5.2.4: %73 is "s", and dot segments resolve.
        assert_eq!(fetch(&url("/%73tatic/site.css"), "example.com").await.1, "exact");
        assert_eq!(fetch(&url("/x/../static/site.css"), "example.com").await.1, "exact");
        assert_eq!(fetch(&url("/../static/site.css"), "example.com").await.0, 400, "a `..` above the root is refused");
        assert_eq!(fetch(&url("/a%00b"), "example.com").await.0, 400, "a NUL is refused");
        assert_eq!(fetch(&url("/a%zzb"), "example.com").await.0, 400, "an invalid escape is refused");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn methods_and_field_conditions() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let client = Harness::client();
        let url = |path: &str| Harness::url(&soyox, "web", path);

        // A route that does not take the method does not match, and the
        // next one in order is tried.
        let response = client.send(Request::new(Method::GET, url("/only-post")).with_header("host", "example.com")).await.expect("response");
        assert_eq!(Harness::text(response).await, "prefix-root");

        // RFC 9110 §9.3.2: HEAD wherever GET.
        let response = client.send(Request::new(Method::HEAD, url("/only-get")).with_header("host", "example.com")).await.expect("response");
        assert_eq!(response.status_code, 200);

        let response = client.send(Request::new(Method::POST, url("/only-post")).with_header("host", "example.com").with_body("x")).await.expect("response");
        assert_eq!(Harness::text(response).await, "post");

        let beta = client.send(Request::new(Method::GET, url("/beta")).with_header("host", "example.com").with_header("x-beta", "1")).await.expect("response");
        assert_eq!(Harness::text(beta).await, "beta");
        assert_eq!(fetch(&url("/beta"), "example.com").await.1, "stable");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn method_not_allowed_lists_what_is() {
    Harness::run(async {
        let text = r#"
[[listener]]
name = "web"
protocol = "http"
address = "127.0.0.1:0"
[[server]]
default = true
[[server.route]]
exact = "/form"
methods = ["POST"]
respond = { status = 200 }
[[server.route]]
glob = "/f*"
methods = ["GET", "PUT"]
respond = { status = 200 }
"#;
        let soyox = Harness::start(text).await;
        let response = Harness::client().send(Request::new(Method::DELETE, Harness::url(&soyox, "web", "/form"))).await.expect("response");
        // RFC 9110 §15.5.6: a 405 carries Allow, listing what the resource takes.
        assert_eq!(response.status_code, 405);
        let allow: Vec<&str> = response.headers.get("allow").unwrap_or("").split(", ").collect();
        for method in ["POST", "GET", "HEAD", "PUT"] {
            assert!(allow.contains(&method), "{allow:?} lacks {method}");
        }
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn virtual_hosts() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let url = Harness::url(&soyox, "web", "/");
        assert_eq!(fetch(&url, "EXAMPLE.com.").await.1, "prefix-root", "names compare without case or a trailing dot (RFC 9110 §4.2.3)");
        assert_eq!(fetch(&url, "example.com:8080").await.1, "prefix-root", "the port is not part of the name");
        assert_eq!(fetch(&url, "a.example.net").await.1, "exact-host", "an exact name wins over a wildcard");
        assert_eq!(fetch(&url, "b.example.net").await.1, "wildcard");
        assert_eq!(fetch(&url, "c.b.example.net").await.1, "wildcard");
        assert_eq!(fetch(&url, "example.net").await.0, 421, "a wildcard needs a label before it");
        // RFC 9110 §15.5.20: no server here is authoritative for the host.
        assert_eq!(fetch(&url, "unknown.test").await.0, 421);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn default_server_takes_unknown_hosts() {
    Harness::run(async {
        let text = r#"
[[listener]]
name = "web"
protocol = "http"
address = "127.0.0.1:0"
[[server]]
names = ["known.test"]
[[server.route]]
prefix = "/"
respond = { status = 200, body = "known" }
[[server]]
default = true
[[server.route]]
prefix = "/"
respond = { status = 200, body = "fallback" }
"#;
        let soyox = Harness::start(text).await;
        let url = Harness::url(&soyox, "web", "/");
        assert_eq!(fetch(&url, "known.test").await.1, "known");
        assert_eq!(fetch(&url, "other.test").await.1, "fallback");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn redirects_and_fixed_responses() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let client = Harness::client();
        let response =
            client.send(Request::new(Method::GET, Harness::url(&soyox, "web", "/go?a=1")).with_header("host", "example.com")).await.expect("response");
        assert_eq!(response.status_code, 308);
        assert_eq!(response.headers.get("location"), Some("https://example.com/go?a=1"));

        let response =
            client.send(Request::new(Method::GET, Harness::url(&soyox, "web", "/teapot")).with_header("host", "example.com")).await.expect("response");
        assert_eq!(response.status_code, 418);
        assert_eq!(response.headers.get("x-kind"), Some("teapot"));
        assert_eq!(response.headers.get("content-type"), Some("text/plain; charset=utf-8"));
        assert_eq!(response.headers.get("server"), Some("soyox"), "the Server field names no version");
        assert!(response.headers.get("x-request-id").is_some_and(|id| id.len() == 32));
        assert_eq!(Harness::text(response).await, "short and stout");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn a_redirect_from_an_absolute_form_target_is_one_url() {
    Harness::run(async {
        let text = "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nredirect = { status = 308, to = \"https://$host$request_uri\" }\n";
        let soyox = Harness::start(text).await;
        // RFC 9112 §3.2.2: a server MUST accept the absolute form.
        let answer =
            Harness::raw(soyox.addresses("web")[0], b"GET http://site.test/a%20b?c=d HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n", 5.0).await;
        assert!(answer.to_ascii_lowercase().contains("location: https://site.test/a%20b?c=d\r\n"), "{answer}");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn request_ids_are_passed_through_only_when_well_formed() {
    Harness::run(async {
        let soyox = Harness::start(ROUTES).await;
        let client = Harness::client();
        let url = Harness::url(&soyox, "web", "/");
        let response = client
            .send(Request::new(Method::GET, url.as_str()).with_header("host", "example.com").with_header("x-request-id", "abc-123"))
            .await
            .expect("response");
        assert_eq!(response.headers.get("x-request-id"), Some("abc-123"));
        let response = client
            .send(Request::new(Method::GET, url.as_str()).with_header("host", "example.com").with_header("x-request-id", "a b\"c"))
            .await
            .expect("response");
        assert_ne!(response.headers.get("x-request-id"), Some("a b\"c"));
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn unknown_keys_are_errors_with_their_line() {
    let error = Harness::refuse("[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\nadress = \"x\"\n");
    assert!(error.starts_with("test.toml:"), "{error}");
    assert!(error.contains("adress"), "{error}");
}

#[test]
fn semantic_errors_name_their_place() {
    let text = "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n\n[[server]]\ndefault = true\n\n[[server.route]]\nprefix = \"/\"\nproxy = { upstream = \"missing\" }\n";
    let error = Harness::refuse(text);
    assert!(error.starts_with("test.toml:9: server[0].route[0].proxy.upstream:"), "{error}");

    let error = Harness::refuse(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nredirect = { status = 200, to = \"/\" }\n",
    );
    assert!(error.contains("redirect.status"), "{error}");

    let error = Harness::refuse(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\nredirect = { status = 302, to = \"$nope\" }\n",
    );
    assert!(error.contains("unknown variable"), "{error}");

    let error = Harness::refuse(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server]]\ndefault = true\n",
    );
    assert!(error.contains("default"), "{error}");

    let error = Harness::refuse("[[listener]]\nname = \"web\"\nprotocol = \"https\"\naddress = \"127.0.0.1:0\"\n");
    assert!(error.contains("certificate"), "{error}");

    let error = Harness::refuse("[global]\nshutdown_timeout = \"5 parsecs\"\n");
    assert!(error.contains("test.toml:2"), "{error}");
}

/// A route no request can reach protects nothing, and a field no connection
/// will send (RFC 9110 §5.5) answers nothing: both are found when loading.
#[test]
fn what_could_never_work_is_refused_when_loaded() {
    let text = |route: &str| {
        format!("[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\n{route}\n")
    };
    let respond = "respond = { status = 200 }";
    for (key, path) in [
        ("prefix", "/adm%69n"),
        ("prefix", "//admin"),
        ("prefix", "/a/../admin"),
        ("exact", "/a%20b"),
        ("exact", "/a%2520%41"),
        ("exact", "/a/./b"),
        ("exact", "/a/.."),
        ("exact", "/%00"),
        ("glob", "/a//*.css"),
        ("glob", "/%2A/*"),
    ] {
        let error = Harness::refuse(&text(&format!("{key} = \"{path}\"\n{respond}")));
        assert!(error.contains(&format!("server[0].route[0].{key}: ")), "{key} {path}: {error}");
    }
    let error = Harness::refuse(&text("exact = \"/\"\nredirect = { status = 302, to = \"/x\\ny\" }"));
    assert!(error.contains("redirect.to") && error.contains("control character"), "{error}");

    Harness::run(async move {
        // What can match is still taken: a name that holds a `%`, even one
        // that begins an escape (written %25), and a prefix that ends inside a segment.
        let paths = [
            ("prefix", "/.", "/.git"),
            ("exact", "/100%", "/100%25"),
            ("exact", "/a b/", "/a%20b/"),
            ("exact", "/a%2520b", "/a%2520b"),
            ("prefix", "/50%25", "/50%25off"),
            ("glob", "/%252*", "/%252A"),
            ("glob", "/**/x?", "/a/xy"),
        ];
        for (key, path, target) in paths {
            let soyox = Harness::start(&text(&format!("{key} = \"{path}\"\n{respond}"))).await;
            assert_eq!(fetch(&Harness::url(&soyox, "web", target), "x").await.0, 200, "{key} {path}");
            soyox.shutdown(Some(1.0)).await;
        }
    });
}
