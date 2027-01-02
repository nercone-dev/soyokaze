//! Serving files: traversal, hidden files, links, ranges, conditional
//! requests, indexes, listings and precompressed siblings.

mod support;

use std::path::Path;

use soyokaze::{Method, Request};
use support::Harness;

/// A tree to serve under `root`, with a secret beside it.
fn tree(name: &str) -> std::path::PathBuf {
    let base = Harness::directory(name);
    let root = base.join("www");
    std::fs::create_dir_all(root.join("docs")).expect("docs");
    std::fs::create_dir_all(root.join(".hidden")).expect("hidden");
    std::fs::create_dir_all(root.join("empty")).expect("empty");
    std::fs::write(root.join("index.html"), "<p>home</p>").expect("index");
    std::fs::write(root.join("docs/guide.txt"), "0123456789").expect("guide");
    std::fs::write(root.join(".env"), "SECRET=1").expect("env");
    std::fs::write(root.join(".hidden/file"), "hidden").expect("hidden file");
    std::fs::write(root.join("app.js"), "console.log('plain')").expect("js");
    std::fs::write(root.join("app.js.br"), "BROTLI").expect("br");
    std::fs::write(root.join("app.js.gz"), "GZIP").expect("gz");
    std::fs::write(root.join("<b>&.txt"), "x").expect("odd name");
    std::fs::write(base.join("secret.txt"), "outside").expect("secret");
    std::os::unix::fs::symlink(base.join("secret.txt"), root.join("escape.txt")).expect("escape link");
    std::os::unix::fs::symlink(root.join("docs/guide.txt"), root.join("inside.txt")).expect("inside link");
    root
}

/// A server for `root` with `extra` keys in its static table.
fn config(root: &Path, extra: &str) -> String {
    format!(
        "[[listener]]\nname = \"web\"\nprotocol = \"http\"\naddress = \"127.0.0.1:0\"\n[[server]]\ndefault = true\n[[server.route]]\nprefix = \"/\"\n[server.route.static]\nroot = \"{}\"\n{extra}\n",
        root.display()
    )
}

async fn get(url: &str, fields: &[(&str, &str)]) -> soyokaze::Response {
    let mut request = Request::new(Method::GET, url);
    for (name, value) in fields {
        request.headers.append(*name, *value);
    }
    request.headers.set("accept-encoding", "identity");
    Harness::client().send(request).await.expect("a response")
}

#[test]
fn traversal_is_impossible() {
    Harness::run(async {
        let root = tree("traversal");
        let soyox = Harness::start(&config(&root, "")).await;
        let url = |path: &str| Harness::url(&soyox, "web", path);
        for path in ["/../secret.txt", "/%2e%2e/secret.txt", "/%2E%2E%2Fsecret.txt", "/docs/..%2f..%2fsecret.txt", "/docs/%2e%2e/%2e%2e/secret.txt"] {
            let response = get(&url(path), &[]).await;
            assert!(matches!(response.status_code, 400 | 404), "{path} gave {}", response.status_code);
            assert_ne!(Harness::text(response).await, "outside", "{path} escaped the root");
        }
        assert_eq!(get(&url("/docs%00.txt"), &[]).await.status_code, 400);
        assert_eq!(get(&url("/docs/../index.html"), &[]).await.status_code, 200, "`..` inside the root is resolved");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn links_out_of_the_root_are_refused_unless_allowed() {
    Harness::run(async {
        let root = tree("links");
        let soyox = Harness::start(&config(&root, "")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/escape.txt"), &[]).await.status_code, 404);
        let inside = get(&Harness::url(&soyox, "web", "/inside.txt"), &[]).await;
        assert_eq!(Harness::text(inside).await, "0123456789", "a link that stays inside is followed");
        soyox.shutdown(Some(1.0)).await;

        let soyox = Harness::start(&config(&root, "follow_symlinks_outside = true")).await;
        assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/escape.txt"), &[]).await).await, "outside");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn dotfiles_are_hidden_by_default() {
    Harness::run(async {
        let root = tree("dotfiles");
        let soyox = Harness::start(&config(&root, "listing = true")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/.env"), &[]).await.status_code, 404);
        assert_eq!(get(&Harness::url(&soyox, "web", "/.hidden/file"), &[]).await.status_code, 404);
        assert_eq!(get(&Harness::url(&soyox, "web", "/%2eenv"), &[]).await.status_code, 404, "an encoded dot is a dot");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn ranges_and_conditional_requests() {
    Harness::run(async {
        let root = tree("ranges");
        let soyox = Harness::start(&config(&root, "")).await;
        let url = Harness::url(&soyox, "web", "/docs/guide.txt");

        // RFC 9110 §14.2 and §15.3.7.
        let partial = get(&url, &[("range", "bytes=2-4")]).await;
        assert_eq!(partial.status_code, 206);
        assert_eq!(partial.headers.get("content-range"), Some("bytes 2-4/10"));
        assert_eq!(Harness::text(partial).await, "234");

        // RFC 9110 §15.5.17.
        let unsatisfiable = get(&url, &[("range", "bytes=50-")]).await;
        assert_eq!(unsatisfiable.status_code, 416);
        assert_eq!(unsatisfiable.headers.get("content-range"), Some("bytes */10"));

        let full = get(&url, &[]).await;
        assert_eq!(full.headers.get("content-type"), Some("text/plain"));
        let tag = full.headers.get("etag").expect("an ETag").to_owned();
        let modified = full.headers.get("last-modified").expect("Last-Modified").to_owned();

        // RFC 9110 §13.1.2 and §13.1.3.
        assert_eq!(get(&url, &[("if-none-match", &tag)]).await.status_code, 304);
        assert_eq!(get(&url, &[("if-modified-since", &modified)]).await.status_code, 304);
        // RFC 9110 §13.1.1.
        assert_eq!(get(&url, &[("if-match", "\"other\"")]).await.status_code, 412);
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn indexes_directories_and_listings() {
    Harness::run(async {
        let root = tree("indexes");
        let soyox = Harness::start(&config(&root, "listing = true")).await;
        assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/"), &[]).await).await, "<p>home</p>");

        let redirect = get(&Harness::url(&soyox, "web", "/docs?x=1"), &[]).await;
        assert_eq!(redirect.status_code, 301);
        assert_eq!(redirect.headers.get("location"), Some("/docs/?x=1"));

        std::fs::create_dir_all(root.join("my dir")).expect("spaced directory");
        let spaced = get(&Harness::url(&soyox, "web", "/my%20dir"), &[]).await;
        assert_eq!(spaced.headers.get("location"), Some("/my%20dir/"), "encoded once");
        let doubled = get(&Harness::url(&soyox, "web", "//docs"), &[]).await;
        assert_eq!(doubled.headers.get("location"), Some("/docs/"), "never a protocol-relative reference");

        let listing = Harness::text(get(&Harness::url(&soyox, "web", "/"), &[]).await).await;
        assert!(!listing.contains("<b>&"), "names are HTML-escaped");
        let listing = Harness::text(get(&Harness::url(&soyox, "web", "/docs/"), &[]).await).await;
        assert!(listing.contains("guide.txt"));
        let root_listing = get(&Harness::url(&soyox, "web", "/empty/"), &[]).await;
        assert_eq!(root_listing.status_code, 200);
        soyox.shutdown(Some(1.0)).await;

        let soyox = Harness::start(&config(&root, "")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/docs/"), &[]).await.status_code, 404, "listing is off by default");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn listing_escapes_names() {
    Harness::run(async {
        let root = tree("escaping");
        let soyox = Harness::start(&config(&root, "listing = true\nindex = []")).await;
        let listing = Harness::text(get(&Harness::url(&soyox, "web", "/"), &[]).await).await;
        assert!(listing.contains("&lt;b&gt;&amp;.txt"), "{listing}");
        assert!(!listing.contains(".env"), "hidden files are not listed");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn try_files_falls_back() {
    Harness::run(async {
        let root = tree("try");
        let soyox = Harness::start(&config(&root, "try_files = [\"$path\", \"$path.txt\", \"/index.html\"]")).await;
        assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/docs/guide"), &[]).await).await, "0123456789");
        assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/app/route"), &[]).await).await, "<p>home</p>");
        soyox.shutdown(Some(1.0)).await;

        let soyox = Harness::start(&config(&root, "try_files = [\"$path\", \"=410\"]")).await;
        assert_eq!(get(&Harness::url(&soyox, "web", "/nothing"), &[]).await.status_code, 410);
        soyox.shutdown(Some(1.0)).await;
    });
}

/// RFC 9110 §15.4: a redirection that leads back to itself is a loop.
#[test]
fn a_fallback_that_is_a_directory_redirects_nowhere() {
    Harness::run(async {
        let root = tree("loop");
        let soyox = Harness::start(&config(&root, "try_files = [\"$path\", \"/empty\"]")).await;
        for path in ["/nothing", "/nothing/", "/empty/"] {
            assert_eq!(get(&Harness::url(&soyox, "web", path), &[]).await.status_code, 404, "{path}");
        }
        // The path asked for is still sent to its slashed form.
        let response = get(&Harness::url(&soyox, "web", "/empty"), &[]).await;
        assert_eq!((response.status_code, response.headers.get("location")), (301, Some("/empty/")));
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn precompressed_siblings_follow_accept_encoding() {
    Harness::run(async {
        let root = tree("precompressed");
        let soyox = Harness::start(&config(&root, "precompressed = [\"br\", \"gzip\"]")).await;
        let url = Harness::url(&soyox, "web", "/app.js");

        // A HEAD, so the client has no body to decode and the coding
        // soyox chose is left in the field.
        let mut head = Request::new(Method::HEAD, url.as_str());
        head.headers.set("accept-encoding", "gzip;q=1, br;q=0.5");
        let response = Harness::client().send(head).await.expect("response");
        assert_eq!(response.status_code, 200);
        assert!(response.headers.get_all("vary").any(|value| value.eq_ignore_ascii_case("accept-encoding")), "RFC 9110 §12.5.5");
        assert_eq!(response.headers.get("content-type"), Some("text/javascript"), "the type is the original file's");
        assert_eq!(response.headers.get("content-encoding"), Some("gzip"), "the higher quality wins");

        let mut head = Request::new(Method::HEAD, url.as_str());
        head.headers.set("accept-encoding", "br");
        let response = Harness::client().send(head).await.expect("response");
        assert_eq!(response.headers.get("content-encoding"), Some("br"));

        let plain = get(&url, &[]).await;
        assert!(plain.headers.get("content-encoding").is_none());
        assert_eq!(Harness::text(plain).await, "console.log('plain')");
        soyox.shutdown(Some(1.0)).await;
    });
}

#[test]
fn only_get_and_head() {
    Harness::run(async {
        let root = tree("methods");
        let soyox = Harness::start(&config(&root, "")).await;
        let response = Harness::client().send(Request::new(Method::POST, Harness::url(&soyox, "web", "/index.html")).with_body("x")).await.expect("response");
        assert_eq!(response.status_code, 405);
        assert_eq!(response.headers.get("allow"), Some("GET, HEAD"));
        soyox.shutdown(Some(1.0)).await;
    });
}

/// [`config`] with a route ahead of the files that refuses `route`.
fn guarded(root: &Path, route: &str, extra: &str) -> String {
    config(root, extra).replacen("[[server.route]]", &format!("[[server.route]]\n{route}\nrespond = {{ status = 403 }}\n[[server.route]]"), 1)
}

#[test]
fn a_file_answers_to_no_path_but_its_own() {
    Harness::run(async {
        let root = tree("own-path");
        for route in ["exact = \"/docs/guide.txt\"", "glob = \"/docs/*.txt\""] {
            for extra in ["", "try_files = [\"$path\", \"=404\"]", "try_files = [\"$path$is_args$query\", \"=404\"]"] {
                let soyox = Harness::start(&guarded(&root, route, extra)).await;
                assert_eq!(get(&Harness::url(&soyox, "web", "/docs/guide.txt"), &[]).await.status_code, 403, "{route}: the route covers the file");
                // RFC 3986 §3.3 and §6.2.2.2: "/a/" and "/a" are different
                // paths, and an encoded "?" is a character of the path, so
                // none of these is the file the route covers, nor any other.
                for path in ["/docs/guide.txt/", "/docs/guide.txt//", "/docs/guide.txt/.", "/docs/guide.txt%3F", "/docs/guide.txt%3Fx", "/docs/guide.txt%2F"] {
                    let response = get(&Harness::url(&soyox, "web", path), &[]).await;
                    assert!(matches!(response.status_code, 403 | 404), "{route} {extra}: {path} gave {}", response.status_code);
                }
                soyox.shutdown(Some(1.0)).await;
            }
        }
    });
}

#[test]
fn a_question_mark_in_a_name_is_part_of_the_name() {
    Harness::run(async {
        let root = tree("question");
        std::fs::write(root.join("what?.txt"), "asked").expect("file");
        for extra in ["", "try_files = [\"$path\"]"] {
            let soyox = Harness::start(&config(&root, extra)).await;
            assert_eq!(Harness::text(get(&Harness::url(&soyox, "web", "/what%3F.txt"), &[]).await).await, "asked", "{extra}");
            soyox.shutdown(Some(1.0)).await;
        }
    });
}

#[test]
fn an_entry_is_reached_only_by_its_stored_name() {
    Harness::run(async {
        // Where the file system tells the spellings apart, the others name
        // nothing; where it does not, a route for the stored name would not
        // cover them. Either way they are not found.
        let root = tree("spelling");
        std::fs::write(root.join("caf\u{e9}.txt"), "coffee").expect("file");
        std::os::unix::fs::symlink(root.join("docs"), root.join("Linked")).expect("link");
        let soyox = Harness::start(&config(&root, "")).await;
        let status = async |path: &str| get(&Harness::url(&soyox, "web", path), &[]).await.status_code;
        for path in ["/docs/guide.txt", "/caf%C3%A9.txt", "/Linked/guide.txt", "/inside.txt"] {
            assert_eq!(status(path).await, 200, "{path}");
        }
        for path in [
            "/DOCS/guide.txt",
            "/docs/Guide.txt",
            "/Docs/",
            "/Docs",
            "/INDEX.html",
            "/cafe%CC%81.txt",
            "/CAF%C3%89.txt",
            "/linked/guide.txt",
            "/Linked/GUIDE.txt",
            "/Inside.txt",
        ] {
            assert_eq!(status(path).await, 404, "{path}");
        }
        soyox.shutdown(Some(1.0)).await;
    });
}
