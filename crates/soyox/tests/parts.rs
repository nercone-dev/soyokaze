//! The standalone parts: units, templates, globs, paths, the rate limiter,
//! password hashes, timestamps and JSON.

use std::net::IpAddr;
use std::time::{Duration, Instant, UNIX_EPOCH};

use soyox::auth::{BasicAuth, PasswordFile, PasswordHash};
use soyox::log::{JSON, Timestamp};
use soyox::matching::Glob;
use soyox::path::{PathError, RequestPath};
use soyox::ratelimit::RateLimiter;
use soyox::template::{Template, Values};
use soyox::units::{Seconds, Size};

#[test]
fn durations_and_sizes() {
    assert_eq!(Seconds::parse("250ms"), Ok(Seconds(0.25)));
    assert_eq!(Seconds::parse("5m"), Ok(Seconds(300.0)));
    assert_eq!(Seconds::parse("1d"), Ok(Seconds(86_400.0)));
    assert!(Seconds::parse("5").is_err(), "a string needs a unit");
    assert!(Seconds::parse("-1s").is_err());
    assert!(Seconds::parse("5 weeks").is_err());
    assert_eq!(Size::parse("64KiB"), Ok(Size(65_536)));
    assert_eq!(Size::parse("10MB"), Ok(Size(10_000_000)));
    assert!(Size::parse("10mb").is_err(), "units are case-sensitive");
    assert!(Size::parse("99999999999GiB").is_err(), "overflow is refused");
}

#[test]
fn templates() {
    let values = Values { scheme: "https", host: "example.com", port: 8443, path: "/a/b", query: Some("c=d"), request_id: "id", ..Values::default() };
    assert_eq!(Template::parse("$scheme://${host}:$port$request_uri").expect("template").render(&values), "https://example.com:8443/a/b?c=d");
    assert_eq!(Template::parse("$path$is_args$query").expect("template").render(&values), "/a/b?c=d");
    assert_eq!(Template::parse("cost: $$5").expect("template").render(&values), "cost: $5");
    assert!(Template::parse("$unknown").is_err());
    assert!(Template::parse("${host").is_err());
    assert!(Template::parse("a $ b").is_err());
}

#[test]
fn globs() {
    let glob = Glob::parse("/img/*.png").expect("glob");
    assert!(glob.matches("/img/a.png"));
    assert!(!glob.matches("/img/a/b.png"));
    assert!(!glob.matches("/img/a.png.txt"));
    assert!(Glob::parse("/**/x?").expect("glob").matches("/a/b/xy"));
    assert!(!Glob::parse("/x?").expect("glob").matches("/x/"));
    assert!(Glob::parse("img").is_err());
    // Linear time on a path built to make a backtracking matcher explode.
    let hostile = Glob::parse("/*a*a*a*a*a*a*a*a*a*a*b").expect("glob");
    let path = format!("/{}", "a".repeat(4000));
    let started = Instant::now();
    assert!(!hostile.matches(&path));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn request_paths() {
    let path = RequestPath::parse("/a/./b/../c%2Fd?x=1").expect("path");
    assert_eq!(path.normalized, "/a/c/d");
    assert_eq!(path.query.as_deref(), Some("x=1"));
    assert_eq!(path.raw, "/a/./b/../c%2Fd");
    assert_eq!(RequestPath::parse("http://h/x/").expect("absolute form").normalized, "/x/");
    assert_eq!(RequestPath::parse("/a/..").expect("path").normalized, "/");
    assert_eq!(RequestPath::parse("/.."), Err(PathError::AboveRoot));
    assert_eq!(RequestPath::parse("/%"), Err(PathError::BadEscape));
    assert_eq!(RequestPath::parse("/%00"), Err(PathError::Nul));
    assert_eq!(RequestPath::parse("/%ff"), Err(PathError::NotUTF8));
    assert_eq!(RequestPath::parse("*"), Err(PathError::NotAPath));
}

#[test]
fn the_rate_limiter_is_bounded() {
    let limiter = RateLimiter::new(1.0, 1.0, 64);
    let now = Instant::now();
    for index in 0..10_000u32 {
        limiter.admit(Some(IpAddr::from(index.to_be_bytes())), now);
    }
    assert!(limiter.len() <= 64 + RateLimiter::SHARDS, "{} clients remembered", limiter.len());
    let client = Some(IpAddr::from([192, 0, 2, 1]));
    assert!(limiter.admit(client, now));
    assert!(!limiter.admit(client, now));
    assert!(limiter.admit(client, now + Duration::from_secs(1)), "a token comes back after 1/rate seconds");
    // IPv6 clients count by their /64.
    let a: IpAddr = "2001:db8::1".parse().expect("address");
    let b: IpAddr = "2001:db8::2".parse().expect("address");
    assert!(limiter.admit(Some(a), now));
    assert!(!limiter.admit(Some(b), now));
}

#[test]
fn password_hashes() {
    let hash = PasswordHash::generate("correct horse", PasswordHash::MIN_ITERATIONS).expect("hash");
    let stored = hash.encode();
    let read = PasswordHash::parse(&stored).expect("parses");
    assert!(read.verify(b"correct horse"));
    assert!(!read.verify(b"correct horsf"));
    assert!(PasswordHash::parse("sha1$1$x$y").is_err());
    assert!(PasswordFile::parse(&format!("a:{stored}\na:{stored}\n")).is_err(), "a name listed twice");
    assert!(!format!("{read:?}").contains(&stored[stored.len() - 8..]), "Debug does not show the hash");
}

#[test]
fn basic_credentials() {
    let mut headers = soyokaze::Headers::new();
    headers.append("authorization", format!("Basic {}", soyokaze::codecs::base64::Base64::encode(b"user:pa:ss")));
    // RFC 7617 §2: the user-id ends at the first colon.
    assert_eq!(BasicAuth::credentials(&headers), Some(("user".to_owned(), "pa:ss".to_owned())));
    headers.append("authorization", "Basic eDp5");
    assert_eq!(BasicAuth::credentials(&headers), None, "two Authorization fields are not one credential");
}

#[test]
fn timestamps_and_json() {
    assert_eq!(Timestamp::format(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    assert_eq!(Timestamp::format(UNIX_EPOCH + Duration::from_millis(951_782_400_123)), "2000-02-29T00:00:00.123Z");
    assert_eq!(Timestamp::format(UNIX_EPOCH + Duration::from_secs(4_102_444_800)), "2100-01-01T00:00:00.000Z");
    let mut out = String::new();
    JSON::string(&mut out, "a\"b\\c\n\u{1}");
    assert_eq!(out, "\"a\\\"b\\\\c\\n\\u0001\"");
}

#[test]
fn the_least_recently_used_bucket_is_forgotten_first() {
    let mut table = soyox::ratelimit::BucketTable::default();
    let now = Instant::now();
    let (a, b, c): (IpAddr, IpAddr, IpAddr) = ([192, 0, 2, 1].into(), [192, 0, 2, 2].into(), [192, 0, 2, 3].into());
    assert!(table.take(a, 0.001, 1.0, 2, now));
    assert!(table.take(b, 0.001, 1.0, 2, now));
    assert!(!table.take(a, 0.001, 1.0, 2, now), "a's bucket is empty and a is now the most recent");
    assert!(table.take(c, 0.001, 1.0, 2, now), "c pushes out b, the least recently used");
    assert_eq!(table.buckets.len(), 2);
    assert!(!table.take(a, 0.001, 1.0, 2, now), "a was remembered");
    assert!(table.buckets.len() <= 2 && table.recency.len() == table.buckets.len());
}

#[test]
fn only_whole_segments_are_stripped() {
    use soyox::matching::PathPattern;

    let bare = PathPattern::Prefix("/public".to_owned());
    for (path, rest) in [("/public", "/"), ("/public/", "/"), ("/public/a/b", "/a/b"), ("/publicadmin", "/publicadmin"), ("/public../admin", "/public../admin")]
    {
        assert_eq!(bare.rest(path), rest, "{path}");
    }
    let slashed = PathPattern::Prefix("/api/".to_owned());
    assert_eq!(slashed.rest("/api/v1"), "/v1");
    assert_eq!(PathPattern::Prefix("/".to_owned()).rest("/a"), "/a");
}

#[test]
fn requests_with_one_password_wait_for_one_check() {
    // Slow enough a hash that checking each request's would keep the last
    // waiting well past `MAX_WAIT`, on whatever machine this runs.
    let started = Instant::now();
    PasswordHash::derive(b"x", b"saltsalt", 100_000).expect("derives");
    let requests = 80;
    let target = BasicAuth::MAX_WAIT.as_secs_f64() * 2.0 * BasicAuth::MAX_CHECKS as f64 / f64::from(requests);
    let iterations = (target / started.elapsed().as_secs_f64() * 100_000.0).clamp(20_000.0, f64::from(PasswordHash::MAX_ITERATIONS)) as u32;
    let users = std::collections::HashMap::from([("alice".to_owned(), PasswordHash::generate("pw", iterations).expect("hash"))]);
    let auth = std::sync::Arc::new(BasicAuth::new("test".to_owned(), users).expect("auth"));

    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("runtime");
    runtime.block_on(async {
        let mut checks = tokio::task::JoinSet::new();
        for _ in 0..requests {
            let auth = std::sync::Arc::clone(&auth);
            checks.spawn(async move {
                let mut headers = soyokaze::Headers::new();
                headers.append("authorization", format!("Basic {}", soyokaze::codecs::base64::Base64::encode(b"alice:pw")));
                auth.check(&headers).await
            });
        }
        while let Some(admitted) = checks.join_next().await {
            assert!(admitted.expect("the check panicked"), "a right password was refused");
        }
    });
}
