use std::time::{Duration, Instant};

use soyokaze::cookies::{self, StoredCookie};
use soyokaze::types::URL;
use soyokaze::{Cookie, CookieJar, SameSite, SetCookie};

fn url(text: &str) -> URL {
    URL::parse(text).expect("a fixture URL did not parse")
}

#[test]
fn parses_a_cookie_header() {
    let cookie = Cookie::parse("session=abc123; theme=dark");

    assert_eq!(cookie.get("session"), Some("abc123"));
    assert_eq!(cookie.get("theme"), Some("dark"));
    assert_eq!(cookie.get("missing"), None);
    assert_eq!(cookie.build(), "session=abc123; theme=dark");
}

#[test]
fn cookie_parsing_trims_space_and_quotes_and_keeps_the_first_of_a_name() {
    let cookie = Cookie::parse("  a = \"one\" ; a=two; ; no-equals; b=");

    assert_eq!(cookie.get("a"), Some("one"), "the first value of a name wins");
    assert_eq!(cookie.get("b"), Some(""));
    assert_eq!(cookie.pairs.len(), 2, "a pair with no '=' is skipped");
}

#[test]
fn parses_a_set_cookie_header() {
    let header = "session=abc123; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600; Domain=example.test; Path=/app; Secure; HttpOnly; SameSite=Lax";
    let cookie = SetCookie::parse(header).expect("a well-formed Set-Cookie did not parse");

    assert_eq!(cookie.name, "session");
    assert_eq!(cookie.value, "abc123");
    assert_eq!(cookie.expires.as_deref(), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
    assert_eq!(cookie.max_age, Some(3600));
    assert_eq!(cookie.domain.as_deref(), Some("example.test"));
    assert_eq!(cookie.path.as_deref(), Some("/app"));
    assert!(cookie.secure && cookie.http_only);
    assert_eq!(cookie.same_site, Some(SameSite::Lax));
}

#[test]
fn set_cookie_attributes_are_case_insensitive() {
    let cookie = SetCookie::parse("a=1; SECURE; httponly; samesite=STRICT").expect("a Set-Cookie did not parse");

    assert!(cookie.secure && cookie.http_only);
    assert_eq!(cookie.same_site, Some(SameSite::Strict));
}

/// RFC 6265bis §5.6 step 3: a name-value pair with no `=` has an empty
/// name, and the whole pair is the value; step 4 trims both.
#[test]
fn a_pair_without_equals_is_a_nameless_cookie() {
    let cookie = SetCookie::parse("nonsense; Path=/").expect("a nameless Set-Cookie did not parse");
    assert_eq!((cookie.name.as_str(), cookie.value.as_str()), ("", "nonsense"));
    assert_eq!(cookie.path.as_deref(), Some("/"), "the attributes are read as for any cookie");

    let cookie = SetCookie::parse(" \ttoken ").expect("a nameless Set-Cookie did not parse");
    assert_eq!((cookie.name.as_str(), cookie.value.as_str()), ("", "token"));

    let cookie = SetCookie::parse("=value").expect("an empty name before = did not parse");
    assert_eq!((cookie.name.as_str(), cookie.value.as_str()), ("", "value"));
}

/// RFC 6265bis §4.1.1: "servers MUST NOT produce nameless cookies".
#[test]
fn a_nameless_cookie_is_never_written() {
    assert!(SetCookie::new("", "token").build().is_err());
}

/// RFC 6265bis §5.7 step 2: a cookie whose name and value are both empty is
/// ignored entirely.
#[test]
fn a_cookie_with_an_empty_name_and_value_is_ignored() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["", "=", " = ; Path=/"], now);

    assert_eq!(jar.cookie(&target, now), None);
    assert!(jar.entries.lock().expect("poisoned").is_empty());
}

/// RFC 6265bis §5.7 step 22: a nameless cookie whose value begins with
/// `__Secure-` or `__Host-`, compared case-insensitively, is ignored, even
/// from a secure origin and with every attribute the prefix asks for.
#[test]
fn a_nameless_cookie_may_not_look_like_a_prefixed_one() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    for value in ["__Secure-id=1; Secure", "__Host-id=1; Secure; Path=/"] {
        assert!(!SetCookie::parse(&format!("={value}")).expect("did not parse").admissible(true), "={value}");
    }
    jar.learn(&target, &["__Secure-token; Secure", "__HOST-token; Secure; Path=/", "=__secure-x; Secure", "=__host-y; Secure; Path=/"], now);

    assert_eq!(jar.cookie(&target, now), None, "a nameless cookie would be sent as a bare value that reads as a prefixed cookie");
}

/// RFC 6265bis §5.8.3 step 6: a nameless cookie is serialized as its value
/// alone, with no `=`, among the others in the usual order.
#[test]
fn a_nameless_cookie_is_sent_as_its_value_alone() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "token", "b=2"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=1; token; b=2"));
}

/// RFC 6265bis §5.7 step 23: a nameless cookie replaces the nameless cookie
/// of the same domain, host-only flag and path, as any other does.
#[test]
fn a_nameless_cookie_replaces_the_previous_one() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["first", "second"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("second"));
}

/// RFC 6265bis §5.7 step 23: the cookie a new one replaces has the same
/// name, domain, host-only flag and path. A host-only cookie and a domain
/// cookie of the same domain are two cookies, and setting or deleting one
/// leaves the other.
#[test]
fn a_host_only_cookie_and_a_domain_cookie_are_distinct() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let host = url("https://example.test/");
    let sub = url("https://www.example.test/");

    jar.learn(&host, &["a=host"], now);
    jar.learn(&host, &["a=domain; Domain=example.test"], now);

    assert_eq!(jar.cookie(&host, now).as_deref(), Some("a=host; a=domain"), "the domain cookie must not overwrite the host-only one");
    assert_eq!(jar.cookie(&sub, now).as_deref(), Some("a=domain"), "the host-only cookie must stay off subdomains");

    jar.learn(&host, &["a=; Max-Age=0; Domain=example.test"], now);
    assert_eq!(jar.cookie(&host, now).as_deref(), Some("a=host"), "deleting the domain cookie must leave the host-only one");
    assert_eq!(jar.cookie(&sub, now), None);

    jar.learn(&host, &["a=domain; Domain=example.test"], now);
    jar.learn(&host, &["a=; Max-Age=0"], now);
    assert_eq!(jar.cookie(&host, now).as_deref(), Some("a=domain"), "deleting the host-only cookie must leave the domain one");
}

#[test]
fn a_max_age_must_be_a_signed_run_of_digits() {
    assert_eq!(SetCookie::age("0"), Some(0));
    assert_eq!(SetCookie::age("-1"), Some(-1));
    assert_eq!(SetCookie::age(""), None);
    assert_eq!(SetCookie::age("+1"), None);
    assert_eq!(SetCookie::age("1.5"), None);

    assert_eq!(SetCookie::age("99999999999999999999999"), Some(i64::MAX));
}

/// RFC 6265bis §5.6.1 and §5.6.2: an `Expires` that does not parse as a
/// cookie-date, and a `Max-Age` that is not an optional `-` and digits, are
/// ignored, so an earlier valid one stands. §5.7: of attributes that were
/// not ignored, the last stands, and an unrecognised `SameSite` is the
/// default enforcement (§5.6.7), not ignored.
#[test]
fn an_attribute_that_does_not_parse_leaves_an_earlier_one_standing() {
    let cookie = SetCookie::parse("a=1; Max-Age=60; Max-Age=soon; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Expires=whenever").expect("refused");
    assert_eq!(cookie.max_age, Some(60));
    assert_eq!(cookie.expires.as_deref(), Some("Wed, 21 Oct 2015 07:28:00 GMT"));

    let cookie = SetCookie::parse("a=1; Max-Age=60; Max-Age=-5").expect("refused");
    assert_eq!(cookie.max_age, Some(-5), "the last valid Max-Age stands");

    let cookie = SetCookie::parse("a=1; SameSite=Strict; SameSite=sometimes").expect("refused");
    assert_eq!(cookie.same_site, None, "an unrecognised SameSite is the default enforcement");
}

#[test]
fn builds_a_set_cookie_header() {
    let mut cookie = SetCookie::new("session", "abc123");
    cookie.max_age = Some(3600);
    cookie.domain = Some("example.test".to_owned());
    cookie.path = Some("/".to_owned());
    cookie.secure = true;
    cookie.http_only = true;
    cookie.same_site = Some(SameSite::None);

    assert_eq!(cookie.build().ok().as_deref(), Some("session=abc123; Max-Age=3600; Domain=example.test; Path=/; Secure; HttpOnly; SameSite=None"),);
}

#[test]
fn refuses_to_build_a_cookie_that_would_not_survive_the_wire() {
    assert!(SetCookie::new("", "value").build().is_err(), "a name is required");
    assert!(SetCookie::new("bad name", "value").build().is_err(), "a name must be a token");
    assert!(SetCookie::new("name", "with;semicolon").build().is_err());
    assert!(SetCookie::new("name", "with space").build().is_err());
    assert!(SetCookie::new("name", "with\"quote").build().is_err());
    assert!(SetCookie::new("name", "with\\backslash").build().is_err());

    assert!(SetCookie::new("name", "").build().is_ok(), "an empty value is legitimate");
}

#[test]
fn same_site_values_round_trip() {
    for value in [SameSite::Strict, SameSite::Lax, SameSite::None] {
        assert_eq!(SameSite::parse(value.as_str()), Some(value));
        assert_eq!(SameSite::parse(&value.as_str().to_ascii_uppercase()), Some(value));
    }

    assert_eq!(SameSite::parse("nonsense"), None);
}

#[test]
fn paths_match_by_segment() {
    assert!(cookies::StoredCookie::path_matches("/app", "/app"));
    assert!(cookies::StoredCookie::path_matches("/app/page", "/app"));
    assert!(cookies::StoredCookie::path_matches("/app/page", "/app/"));
    assert!(cookies::StoredCookie::path_matches("/app?q=1", "/app"));
    assert!(cookies::StoredCookie::path_matches("/anything", "/"));
    assert!(!cookies::StoredCookie::path_matches("/application", "/app"));
    assert!(!cookies::StoredCookie::path_matches("/other", "/app"));
}

#[test]
fn a_default_path_is_the_directory_of_the_target() {
    assert_eq!(cookies::StoredCookie::default_path("/app/page.html"), "/app");
    assert_eq!(cookies::StoredCookie::default_path("/app/sub/page"), "/app/sub");
    assert_eq!(cookies::StoredCookie::default_path("/page"), "/");
    assert_eq!(cookies::StoredCookie::default_path("/"), "/");
    assert_eq!(cookies::StoredCookie::default_path("/app/page?q=1"), "/app");
}

#[test]
fn a_stored_cookie_matches_the_host_it_was_set_for() {
    let now = Instant::now();

    let host_only =
        StoredCookie { name: "a".into(), value: "1".into(), domain: "example.test".into(), host_only: true, path: "/".into(), secure: false, expires: None };

    assert!(host_only.matches(&url("http://example.test/"), now));
    assert!(!host_only.matches(&url("http://api.example.test/"), now));

    let with_subdomains = StoredCookie { host_only: false, ..host_only.clone() };
    assert!(with_subdomains.matches(&url("http://api.example.test/"), now));
    assert!(!with_subdomains.matches(&url("http://notexample.test/"), now));

    let secure = StoredCookie { secure: true, ..host_only.clone() };
    assert!(secure.matches(&url("https://example.test/"), now));
    assert!(!secure.matches(&url("http://example.test/"), now), "a secure cookie is not sent in the clear");

    let expired = StoredCookie { expires: Some(now), ..host_only };
    assert!(!expired.matches(&url("http://example.test/"), now));
}

#[test]
fn the_jar_learns_and_returns_a_cookie() {
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("https://example.test/app/page"), &["session=abc123; Max-Age=3600"], now);

    assert_eq!(jar.cookie(&url("https://example.test/app/other"), now).as_deref(), Some("session=abc123"));
    assert_eq!(jar.cookie(&url("https://example.test/elsewhere"), now), None, "the default path is /app");
}

#[test]
fn a_later_set_cookie_replaces_the_earlier_one() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1"], now);
    jar.learn(&target, &["a=2"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=2"));
}

#[test]
fn a_max_age_of_zero_removes_a_cookie() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1"], now);
    jar.learn(&target, &["a=1; Max-Age=0"], now);

    assert_eq!(jar.cookie(&target, now), None);
}

#[test]
fn the_jar_forgets_a_cookie_once_it_expires() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1; Max-Age=60"], now);
    assert!(jar.cookie(&target, now).is_some());
    assert_eq!(jar.cookie(&target, now + Duration::from_secs(61)), None);

    jar.prune(now + Duration::from_secs(61));
    assert_eq!(jar.cookie(&target, now), None, "pruning should have dropped it for good");
}

/// RFC 6265bis §5.6 step 1: a field carrying a control character is ignored
/// entirely, and the rest of the batch is still read. (A field with no `=`
/// is not one of these: it is a nameless cookie, §5.6 step 3.)
#[test]
fn the_jar_skips_a_set_cookie_it_cannot_parse() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["bad\u{1}=1", "a=1"], now);
    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=1"));
}

#[test]
fn the_jar_joins_every_matching_cookie() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "b=2"], now);

    let joined = jar.cookie(&target, now).expect("no cookies matched");
    assert!(joined.contains("a=1") && joined.contains("b=2") && joined.contains("; "));
}

#[test]
fn a_domain_cannot_fill_the_jar_with_new_names() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    let ceiling = jar.limits.max_cookies_per_domain as usize;

    for index in 0..(ceiling * 4) {
        jar.learn(&target, &[&format!("name{index}=value")], now);
    }

    let held = jar.entries.lock().expect("the jar was poisoned").len();
    assert!(held <= ceiling, "one host stored {held} cookies");
}

#[test]
fn many_hosts_cannot_fill_the_jar_either() {
    let jar = CookieJar::new();
    let now = Instant::now();

    let ceiling = jar.limits.max_cookies as usize;

    for index in 0..(ceiling + 64) {
        let target = url(&format!("https://host{index}.test/"));
        jar.learn(&target, &["session=value"], now);
    }

    let held = jar.entries.lock().expect("the jar was poisoned").len();
    assert!(held <= ceiling, "the jar stored {held} cookies");
}

/// One party holds every name under its registrable domain, and with a
/// wildcard DNS entry can make up as many hosts as it likes. Counted per
/// host, those would each get an allowance and together push every other
/// site's cookies out of the jar.
#[test]
fn subdomains_share_their_registrable_domains_allowance() {
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 100, max_cookies_per_domain: 2 });
    let now = Instant::now();

    for host in ["a.evil.example", "b.evil.example", "c.evil.example"] {
        jar.learn(&url(&format!("https://{host}/")), &["x=1"], now);
    }

    let held = jar.entries.lock().expect("poisoned").len();
    assert_eq!(held, 2, "three hosts under evil.example held {held} cookies against an allowance of 2");
    assert_eq!(jar.cookie(&url("https://a.evil.example/"), now), None, "the oldest of the group gives way");
}

#[test]
fn a_wildcard_domain_cannot_push_other_sites_out_of_a_full_jar() {
    let now = Instant::now();
    let victim = url("https://victim.example/");

    // With the default limits.
    let jar = CookieJar::new();
    jar.learn(&victim, &["session=kept"], now);
    let per_host = jar.limits.max_cookies_per_domain as usize;
    let hosts = jar.limits.max_cookies as usize / per_host + 10;
    for host in 0..hosts {
        let target = url(&format!("https://a{host}.evil.example/"));
        let values: Vec<String> = (0..per_host).map(|index| format!("n{index}=v")).collect();
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        jar.learn(&target, &values, now);
    }
    assert_eq!(jar.cookie(&victim, now).as_deref(), Some("session=kept"), "another site's cookies pushed the victim's out");

    // And with a per-domain allowance as large as the jar, so the jar
    // itself fills: the excess must still come from the largest group.
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 20, max_cookies_per_domain: 20 });
    jar.learn(&victim, &["session=kept"], now);
    for host in 0..40 {
        jar.learn(&url(&format!("https://a{host}.evil.example/")), &["n=v"], now);
    }
    assert_eq!(jar.cookie(&victim, now).as_deref(), Some("session=kept"), "the jar's own ceiling took the victim's cookie");
    assert!(jar.entries.lock().expect("poisoned").len() <= 20, "the jar kept more than its ceiling");
}

/// The registrable domain is the public suffix and one label more (the
/// Public Suffix List's definition), whatever kind of rule decided the
/// suffix.
#[test]
fn the_registrable_domain_follows_the_suffix_rules() {
    use soyokaze::PublicSuffixes;

    let list = soyokaze::PublicSuffixList::parse("uk\nco.uk\n*.ck\n!www.ck\n");
    assert_eq!(list.registrable_domain("www.example.co.uk"), "example.co.uk");
    assert_eq!(list.registrable_domain("example.co.uk"), "example.co.uk");
    assert_eq!(list.registrable_domain("a.b.example.ck"), "b.example.ck", "*.ck makes example.ck a suffix");
    assert_eq!(list.registrable_domain("x.www.ck"), "www.ck", "!www.ck makes ck the suffix of www.ck");
    assert_eq!(list.registrable_domain("co.uk"), "co.uk", "a suffix has no label to spare and stands for itself");

    assert_eq!(soyokaze::SingleLabel.registrable_domain("a.b.example"), "b.example");
    assert_eq!(soyokaze::SingleLabel.registrable_domain("192.0.2.1"), "192.0.2.1", "an address is not a name under a suffix");
}

#[test]
fn an_expired_cookie_makes_room_for_a_new_one() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    for index in 0..jar.limits.max_cookies_per_domain {
        jar.learn(&target, &[&format!("name{index}=value; Max-Age=1")], now);
    }

    let later = now + Duration::from_secs(2);
    jar.learn(&target, &["fresh=value", "other=value"], later);

    assert_eq!(jar.cookie(&target, later).as_deref(), Some("fresh=value; other=value"));
}

#[test]
fn an_unreachable_expiry_does_not_overflow_the_clock() {
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &[&format!("session=value; Max-Age={}", i64::MAX)], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("session=value"));
}

/// A jar's ceilings are its own, not the whole crate's.
///
/// A cookie jar that cannot be built without QPACK timeouts and HTTP/2 window
/// sizes is not a cookie jar; these are the only two numbers it needs.
#[test]
fn a_jar_is_built_from_its_own_limits() {
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 2, max_cookies_per_domain: 1 });
    let now = Instant::now();

    jar.learn(&url("https://a.test/"), &["one=1"], now);
    jar.learn(&url("https://b.test/"), &["two=2"], now);
    jar.learn(&url("https://c.test/"), &["three=3"], now);

    assert!(jar.entries.lock().expect("poisoned").len() <= 2, "the jar kept more than its ceiling");
}

#[test]
fn the_whole_limits_still_configure_a_jar() {
    let limits = soyokaze::Limits { max_cookies: 7, ..soyokaze::Limits::default() };
    let jar = CookieJar::new().with_limits(limits);

    assert_eq!(jar.limits.max_cookies, 7);
    assert_eq!(jar.limits.max_cookies_per_domain, soyokaze::Limits::default().max_cookies_per_domain);
}

// ---------------------------------------------------------------- conformance

#[test]
fn a_cookie_may_only_be_scoped_to_a_domain_the_response_came_from() {
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("https://evil.test/"), &["a=1; Domain=victim.test", "b=1; Domain=test", "c=1; Domain=evil.test.attacker.test"], now);

    assert_eq!(
        jar.cookie(&url("https://victim.test/"), now),
        None,
        "RFC 6265 5.3: a cookie whose Domain the request host does not domain-match is ignored entirely"
    );
    assert_eq!(jar.cookie(&url("https://other.test/"), now), None, "a bare registry must not be claimable");
    assert_eq!(jar.cookie(&url("https://evil.test/"), now), None, "nor may a domain the host is not under");
}

#[test]
fn a_cookie_scoped_to_the_host_or_a_parent_of_it_is_kept() {
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("https://shop.example.test/"), &["a=1; Domain=example.test", "b=2; Domain=shop.example.test", "c=3"], now);

    let sent = jar.cookie(&url("https://shop.example.test/"), now).expect("the cookies were not kept");
    assert!(sent.contains("a=1") && sent.contains("b=2") && sent.contains("c=3"));

    let parent = jar.cookie(&url("https://example.test/"), now).expect("the parent domain cookie was not kept");
    assert!(parent.contains("a=1"), "a cookie for a parent domain reaches the parent");
    assert!(!parent.contains("b=2"), "one scoped to a subdomain does not");
    assert!(!parent.contains("c=3"), "and neither does a host-only one");
}

#[test]
fn an_address_may_only_set_a_cookie_for_itself() {
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("https://192.0.2.10/"), &["a=1; Domain=0.2.10", "b=2; Domain=192.0.2.10", "c=3"], now);

    let sent = jar.cookie(&url("https://192.0.2.10/"), now).expect("the host-only cookies were not kept");
    assert!(!sent.contains("a=1"), "an address is not a subdomain of its own tail");
    assert!(sent.contains("b=2") && sent.contains("c=3"));
}

#[test]
fn domain_matching_follows_the_dot_boundary() {
    assert!(StoredCookie::domain_matches("example.test", "example.test"));
    assert!(StoredCookie::domain_matches("a.example.test", "example.test"));
    assert!(!StoredCookie::domain_matches("notexample.test", "example.test"), "the boundary is a dot, not a suffix");
    assert!(!StoredCookie::domain_matches("example.test", "a.example.test"));
    assert!(!StoredCookie::domain_matches("192.0.2.10", "0.2.10"), "an address matches only itself");
}

#[test]
fn a_jar_that_may_hold_nothing_holds_nothing() {
    let limits = soyokaze::types::Limits { max_cookies: 0, ..soyokaze::types::Limits::default() };
    let jar = CookieJar::new().with_limits(limits);
    let now = Instant::now();

    jar.learn(&url("https://example.test/"), &["a=1", "b=2"], now);

    assert_eq!(jar.cookie(&url("https://example.test/"), now), None, "a ceiling of zero turns the jar off");
}

#[test]
fn a_non_secure_origin_cannot_set_a_secure_cookie() {
    // RFC 6265bis §5.7 step 10.
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("http://example.test/"), &["sid=x; Secure"], now);
    assert_eq!(jar.cookie(&url("https://example.test/"), now), None);
}

#[test]
fn a_non_secure_origin_cannot_overwrite_or_delete_a_secure_cookie() {
    // RFC 6265bis §5.7 step 16 ("Leave Secure Cookies Alone").
    let jar = CookieJar::new();
    let now = Instant::now();
    let secure = url("https://example.test/");
    let plain = url("http://example.test/");

    jar.learn(&secure, &["sid=good; Secure; Path=/"], now);
    jar.learn(&plain, &["sid=attacker; Path=/"], now);
    jar.learn(&plain, &["sid=; Path=/; Max-Age=0"], now);
    jar.learn(&plain, &["sid=shadow; Path=/app"], now);

    assert_eq!(jar.cookie(&url("https://example.test/app/x"), now).as_deref(), Some("sid=good"));
}

#[test]
fn a_past_expires_deletes_a_cookie_and_a_future_one_keeps_it() {
    // RFC 6265 §5.3 step 3.
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["sid=secret"], now);
    jar.learn(&target, &["sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], now);
    assert_eq!(jar.cookie(&target, now), None);

    jar.learn(&target, &["kept=1; Expires=Wed, 01 Jan 2200 00:00:00 GMT"], now);
    assert_eq!(jar.cookie(&target, now).as_deref(), Some("kept=1"));
}

#[test]
fn max_age_wins_over_expires() {
    // RFC 6265 §5.3 step 3: Max-Age has precedence.
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=60"], now);
    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=1"));
}

#[test]
fn lifetimes_are_capped_at_four_hundred_days() {
    // RFC 6265bis §5.6.1 and §5.6.2.
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1; Max-Age=99999999999999999999999"], now);
    assert!(jar.cookie(&target, now + Duration::from_secs(399 * 86_400)).is_some());
    assert_eq!(jar.cookie(&target, now + Duration::from_secs(401 * 86_400)), None);
}

#[test]
fn cookie_dates_are_read_by_the_rfc_6265_algorithm() {
    // RFC 6265 §5.1.1, against values computed independently.
    assert_eq!(SetCookie::date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(SetCookie::date("Wed, 21 Oct 2015 07:28:00 GMT"), Some(1_445_412_480));
    assert_eq!(SetCookie::date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777), "RFC 850 form, two-digit year");
    assert_eq!(SetCookie::date("Sun Nov  6 08:49:37 1994"), Some(784_111_777), "asctime form");
    assert_eq!(SetCookie::date("Tue, 29 Feb 2000 00:00:00 GMT"), Some(951_782_400), "2000 is a leap year");

    assert_eq!(SetCookie::date("Fri, 30 Feb 2001 00:00:00 GMT"), None, "February 30 does not exist");
    assert_eq!(SetCookie::date("Thu, 01 Jan 1600 00:00:00 GMT"), None, "years before 1601 are refused");
    assert_eq!(SetCookie::date("Thu, 01 Jan 2000 24:00:00 GMT"), None, "hour 24 is refused");
    assert_eq!(SetCookie::date("Thu, 01 Jan 2000"), None, "a time is required");
    assert_eq!(SetCookie::date("not a date"), None);
}

#[test]
fn cookie_dates_take_any_token_order_and_delimiters() {
    // RFC 6265 §5.1.1: tokens are split on delimiters and recognised by
    // shape, the first of each kind winning, so order does not matter.
    assert_eq!(SetCookie::date("2021 Jun 9 10:18:14"), Some(1_623_233_894));
    assert_eq!(SetCookie::date("09-Jun-2021 10:18:14"), Some(1_623_233_894));
    assert_eq!(SetCookie::date("10:18:14/2021/june/09"), Some(1_623_233_894), "a month is matched by its first three letters");
    assert_eq!(SetCookie::date("  ;Wed, 09 JUN 2021 10:18:14 GMT;  "), Some(1_623_233_894), "leading and trailing delimiters, any case");
    assert_eq!(SetCookie::date("1 jan 70 0:0:0"), Some(0), "time fields may be one digit");
    assert_eq!(SetCookie::date("1st Jan 1970 00:00:00Z"), Some(0), "a token may run on after its digits");
    assert_eq!(SetCookie::date("00:00:00 01 Jan 1970 12:34:56"), Some(0), "the first time wins");
}

#[test]
fn cookie_dates_widen_two_digit_years() {
    // RFC 6265 §5.1.1 steps 3 and 4: 70 to 99 are 19xx, 0 to 69 are 20xx.
    assert_eq!(SetCookie::date("Thu, 01 Jan 70 00:00:00 GMT"), Some(0));
    assert_eq!(SetCookie::date("Fri, 31 Dec 99 23:59:59 GMT"), Some(946_684_799));
    assert_eq!(SetCookie::date("Sat, 01 Jan 00 00:00:00 GMT"), Some(946_684_800));
    assert_eq!(SetCookie::date("Tue, 01 Jan 69 00:00:00 GMT"), Some(3_124_224_000));
}

#[test]
fn cookie_dates_out_of_range_are_refused() {
    // RFC 6265 §5.1.1 step 5's bounds, and step 6's date that does not exist.
    assert_eq!(SetCookie::date("Mon, 01 Jan 1601 00:00:00 GMT"), Some(-11_644_473_600), "1601 is the first year allowed");
    assert_eq!(SetCookie::date("Jan 1 100 00:00:00"), None, "a three-digit year is not widened, and is before 1601");
    assert_eq!(SetCookie::date("Thu, 32 Jan 1970 00:00:00 GMT"), None, "day 32");
    assert_eq!(SetCookie::date("Thu, 00 Jan 1970 00:00:00 GMT"), None, "day 0");
    assert_eq!(SetCookie::date("Thu, 01 Jan 1970 00:60:00 GMT"), None, "minute 60");
    assert_eq!(SetCookie::date("Thu, 01 Jan 1970 00:00:60 GMT"), None, "second 60");
    assert_eq!(SetCookie::date("Thu, 29 Feb 2024 00:00:00 GMT"), Some(1_709_164_800), "2024 is a leap year");
    assert_eq!(SetCookie::date("Thu, 29 Feb 1900 00:00:00 GMT"), None, "1900 is not a leap year");
    assert_eq!(SetCookie::date("Wed, 31 Apr 2021 00:00:00 GMT"), None, "April has 30 days");
    assert_eq!(SetCookie::date("Jan 1970 00:00:00"), None, "a day is required");
    assert_eq!(SetCookie::date("01 1970 00:00:00"), None, "a month is required");
    assert_eq!(SetCookie::date("01 Jan 00:00:00"), None, "a year is required");
}

#[test]
fn cookie_prefixes_are_enforced() {
    // RFC 6265bis §4.1.3.
    let jar = CookieJar::new();
    let now = Instant::now();
    let secure = url("https://a.example.test/");

    for refused in
        ["__Secure-a=1", "__Host-a=1; Secure", "__Host-a=1; Secure; Path=/; Domain=example.test", "__Host-a=1; Secure; Path=/app", "__host-a=1; Path=/"]
    {
        jar.learn(&secure, &[refused], now);
        assert_eq!(jar.cookie(&secure, now), None, "{refused:?} should be refused");
    }

    jar.learn(&url("http://a.example.test/"), &["__Secure-b=1; Secure"], now);
    assert_eq!(jar.cookie(&secure, now), None, "a __Secure- cookie needs a secure origin");

    jar.learn(&secure, &["__Host-c=1; Secure; Path=/", "__Secure-d=1; Secure"], now);
    assert_eq!(jar.cookie(&secure, now).as_deref(), Some("__Host-c=1; __Secure-d=1"));
}

#[test]
fn oversized_and_control_carrying_cookies_are_ignored() {
    // RFC 6265bis §5.6 steps 1-4.
    assert!(SetCookie::parse(&format!("a={}", "x".repeat(4096))).is_err(), "name and value together over 4096 octets");
    assert!(SetCookie::parse(&format!("a={}", "x".repeat(4095))).is_ok());
    assert!(SetCookie::parse("a=b\u{0}c").is_err());
    assert!(SetCookie::parse("a=b\rc").is_err());
    assert!(SetCookie::parse("a=b\tc").is_ok(), "horizontal tab is allowed");

    let long_path = SetCookie::parse(&format!("a=1; Path=/{}", "p".repeat(1024))).expect("an over-long attribute is ignored, not the cookie");
    assert_eq!(long_path.path, None);
}

#[test]
fn building_refuses_attributes_that_would_inject_more_attributes() {
    let mut cookie = SetCookie::new("sid", "v");
    cookie.path = Some("/; Domain=evil.example; SameSite=None".into());
    assert!(cookie.build().is_err());

    let mut cookie = SetCookie::new("sid", "v");
    cookie.domain = Some("example.test; Secure".into());
    assert!(cookie.build().is_err());

    let mut cookie = SetCookie::new("sid", "v");
    cookie.expires = Some("Thu, 01 Jan 1970 00:00:00 GMT\r\nX: y".into());
    assert!(cookie.build().is_err());
}

#[test]
fn longer_paths_are_sent_first() {
    // RFC 6265 §5.4 step 2.
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/app/page");

    jar.learn(&target, &["root=1; Path=/", "deep=1; Path=/app"], now);
    assert_eq!(jar.cookie(&target, now).as_deref(), Some("deep=1; root=1"));
}

// ------------------------------------------------------ public suffixes

/// A fragment in the Public Suffix List text format, covering what the
/// format allows: comments, blank lines, trailing text after whitespace,
/// wildcards, exceptions and Unicode labels.
const LIST: &str = "\
// ===BEGIN ICANN DOMAINS===
com
uk
co.uk

// wildcard with exceptions, as the list's own examples
ck
*.ck
!www.ck
jp
*.kawasaki.jp
!city.kawasaki.jp
cn
公司.cn
github.io   trailing text is not part of the rule
";

fn list() -> std::sync::Arc<cookies::PublicSuffixList> {
    std::sync::Arc::new(cookies::PublicSuffixList::parse(LIST))
}

/// The list's matching algorithm, with the examples of its test data
/// (publicsuffix/list `tests/test_psl.txt`): an exception rule prevails, a
/// wildcard covers exactly one more label, the rule with most labels wins,
/// and with nothing matching the default rule `*` covers the last label.
#[test]
fn the_public_suffix_algorithm_follows_the_list_specification() {
    let list = cookies::PublicSuffixList::parse(LIST);

    for (domain, suffix) in [
        ("com", "com"),
        ("example.com", "com"),
        ("b.example.com", "com"),
        ("example.uk", "uk"),
        ("example.co.uk", "co.uk"),
        ("b.example.co.uk", "co.uk"),
        ("ck", "ck"),
        ("test.ck", "test.ck"),
        ("b.test.ck", "test.ck"),
        ("www.ck", "ck"),
        ("www.www.ck", "ck"),
        ("kawasaki.jp", "jp"),
        ("c.kawasaki.jp", "c.kawasaki.jp"),
        ("b.c.kawasaki.jp", "c.kawasaki.jp"),
        ("city.kawasaki.jp", "kawasaki.jp"),
        ("b.city.kawasaki.jp", "kawasaki.jp"),
        ("example", "example"),
        ("example.example", "example"),
        ("xn--55qx5d.cn", "xn--55qx5d.cn"),
        ("a.xn--55qx5d.cn", "xn--55qx5d.cn"),
        ("user.github.io", "github.io"),
    ] {
        assert_eq!(list.public_suffix(domain), suffix, "{domain}");
    }

    assert!(!list.rules.iter().any(|rule| rule.contains(' ') || rule.contains("//")), "{:?}", list.rules);
}

/// RFC 3492 §7.1 sample strings, and the label the list writes `公司`.
#[test]
fn punycode_encodes_the_specification_samples() {
    for (unicode, encoded) in [
        ("\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}", "ihqwcrb4cv8a8dqg056pqjye"),
        ("3\u{5e74}B\u{7d44}\u{91d1}\u{516b}\u{5148}\u{751f}", "3B-ww4c5e180e575a65lsy2b"),
        ("\u{305d}\u{306e}\u{30b9}\u{30d4}\u{30fc}\u{30c9}\u{3067}", "d9juau41awczczp"),
        ("-> $1.00 <-", "-> $1.00 <--"),
        ("公司", "55qx5d"),
        ("bücher", "bcher-kva"),
    ] {
        assert_eq!(soyokaze::codecs::punycode::Punycode::encode(unicode).as_deref(), Some(encoded), "{unicode}");
    }
}

/// RFC 6265 §5.3 step 5: a `Domain` that is a public suffix is ignored unless
/// it is the request host, which then gets a host-only cookie.
#[test]
fn a_cookie_scoped_to_a_public_suffix_is_refused() {
    let now = Instant::now();

    for (origin, attribute) in [
        ("https://evil.example.co.uk/", "co.uk"),
        ("https://evil.github.io/", "github.io"),
        ("https://a.b.kawasaki.jp/", "b.kawasaki.jp"),
        ("https://evil.example.com/", ".COM"),
    ] {
        let jar = CookieJar::new().with_suffixes(list());
        jar.learn(&url(origin), &[&format!("tossed=1; Domain={attribute}")], now);
        assert_eq!(jar.entries.lock().unwrap().len(), 0, "Domain={attribute} from {origin} was stored");
    }

    // An exception rule takes the name out of the public suffixes again.
    let jar = CookieJar::new().with_suffixes(list());
    jar.learn(&url("https://shop.city.kawasaki.jp/"), &["a=1; Domain=city.kawasaki.jp"], now);
    assert_eq!(jar.cookie(&url("https://other.city.kawasaki.jp/"), now).as_deref(), Some("a=1"));

    // The registrable domain itself is fine, and is shared with its subdomains.
    let jar = CookieJar::new().with_suffixes(list());
    jar.learn(&url("https://www.example.co.uk/"), &["a=1; Domain=example.co.uk"], now);
    assert_eq!(jar.cookie(&url("https://shop.example.co.uk/"), now).as_deref(), Some("a=1"));
    assert_eq!(jar.cookie(&url("https://other.co.uk/"), now), None);
}

/// RFC 6265 §5.3 step 5: "If the domain-attribute is identical to the
/// canonicalized request-host: Let the domain-attribute be the empty string",
/// which makes the cookie host-only.
#[test]
fn a_public_suffix_that_is_the_request_host_becomes_host_only() {
    let now = Instant::now();
    let jar = CookieJar::new().with_suffixes(list());

    jar.learn(&url("https://github.io/"), &["a=1; Domain=github.io"], now);

    let entries = jar.entries.lock().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].host_only, "a public suffix host's own cookie must be host-only");
    drop(entries);

    assert_eq!(jar.cookie(&url("https://github.io/"), now).as_deref(), Some("a=1"));
    assert_eq!(jar.cookie(&url("https://user.github.io/"), now), None, "a host-only cookie reached a subdomain");
}

/// Without a list, the default rule `*` alone still applies: a single label is
/// a public suffix.
#[test]
fn without_a_list_only_a_single_label_is_a_public_suffix() {
    let now = Instant::now();

    let jar = CookieJar::new();
    jar.learn(&url("https://evil.example.com/"), &["a=1; Domain=com"], now);
    assert!(jar.entries.lock().unwrap().is_empty());

    let jar = CookieJar::new();
    jar.learn(&url("https://localhost/"), &["a=1; Domain=localhost"], now);
    assert!(jar.entries.lock().unwrap()[0].host_only);

    use soyokaze::cookies::PublicSuffixes;
    assert!(cookies::SingleLabel.is_public_suffix("com"));
    assert!(!cookies::SingleLabel.is_public_suffix("co.uk"));
}

/// A jar already shared — as a client's is — can be given a list afterwards.
#[test]
fn a_shared_jar_takes_a_list_later() {
    let now = Instant::now();
    // Starts from the list-less default rule alone, as a jar built without
    // the `psl` feature does.
    let jar = std::sync::Arc::new(CookieJar::new().with_suffixes(std::sync::Arc::new(cookies::SingleLabel)));

    jar.learn(&url("https://evil.example.co.uk/"), &["before=1; Domain=co.uk"], now);
    jar.set_suffixes(list());
    jar.learn(&url("https://evil.example.co.uk/"), &["after=1; Domain=co.uk"], now);

    let names: Vec<String> = jar.entries.lock().unwrap().iter().map(|cookie| cookie.name.clone()).collect();
    assert_eq!(names, ["before"], "cookies stored before are kept, later ones are judged by the list");
}

/// Lines the format does not describe as rules are skipped, not failed on.
#[test]
fn a_list_skips_what_is_not_a_rule() {
    let list = cookies::PublicSuffixList::parse("// comment\n\n   \na.*.b\n*\n..\nexample\n");
    assert_eq!(list.rules.len(), 1, "{list:?}");
    assert!(list.wildcards.is_empty() && list.exceptions.is_empty());
}

/// The C entry points: a list read from text refuses a public suffix, on a
/// jar handle as on a client's.
#[test]
fn a_list_reaches_a_jar_through_the_c_interface() {
    use soyokaze::cookies::CookieJar;
    use soyokaze::ffi::cookies::soyokaze_cookiejar_free;

    // Declared as C sees them, so the test passes raw pointers as a C caller
    // does rather than the references the Rust signatures take. The jar is
    // opaque to C, which only ever holds a pointer to it.
    #[allow(improper_ctypes)]
    unsafe extern "C" {
        fn soyokaze_cookiejar_new(limits: *const soyokaze::ffi::types::Limits) -> *mut CookieJar;
        fn soyokaze_cookiejar_is_public_suffix(jar: *const CookieJar, domain: *const u8, domain_len: usize) -> bool;
        fn soyokaze_cookiejar_set_public_suffixes(jar: *const CookieJar, text: *const u8, text_len: usize) -> bool;
    }

    let jar = unsafe { soyokaze_cookiejar_new(std::ptr::null()) };
    let domain = |text: &str| unsafe { soyokaze_cookiejar_is_public_suffix(jar, text.as_ptr(), text.len()) };

    // RFC 6265 §5.3 step 5 needs a list: the built-in one (`psl` feature)
    // knows `co.uk`, and without it only the default rule `*` applies.
    assert!(domain("com"), "a single label is always a public suffix");
    assert_eq!(domain("co.uk"), cookies::BundledSuffixes::AVAILABLE, "a new jar starts from the built-in list when there is one");

    assert!(unsafe { soyokaze_cookiejar_set_public_suffixes(jar, LIST.as_ptr(), LIST.len()) });
    assert!(domain("co.uk") && domain("github.io") && !domain("example.co.uk"));

    let invalid = [0xffu8];
    assert!(!unsafe { soyokaze_cookiejar_set_public_suffixes(jar, invalid.as_ptr(), invalid.len()) });
    assert!(domain("co.uk"), "a refused list left the jar's list in place");
    assert!(!unsafe { soyokaze_cookiejar_set_public_suffixes(std::ptr::null(), LIST.as_ptr(), LIST.len()) });

    unsafe { soyokaze_cookiejar_free(jar) };
}

#[test]
fn a_domain_with_a_root_dot_is_refused() {
    // `com.` is the zone `com`: it must not get past the public suffix check.
    let jar = CookieJar::new();
    let now = Instant::now();

    jar.learn(&url("http://evil.com./"), &["a=b; Domain=com."], now);
    assert_eq!(jar.cookie(&url("http://victim.com./"), now), None);

    jar.learn(&url("http://www.example.com./"), &["c=d; Domain=example.com."], now);
    assert_eq!(jar.cookie(&url("http://other.example.com./"), now), None);
}

// ------------------------------------------------- RFC 6265 details

#[test]
fn a_cookie_name_outside_us_ascii_is_not_a_token() {
    // RFC 6265 §4.1.1: cookie-name is a token, which RFC 2616 §2.2 builds from
    // CHAR, the US-ASCII octets 0 to 127. No octet of 0x80 or above is one.
    assert!(SetCookie::new("caf\u{e9}", "1").build().is_err());
    assert!(SetCookie::new("\u{3042}", "1").build().is_err());
    assert!(SetCookie::new("plain-token_1", "1").build().is_ok());
}

#[test]
fn a_cookie_value_loses_one_balanced_pair_of_quotes_and_no_more() {
    // RFC 6265 §4.1.1: cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE ).
    // The quotes come as one pair around the value; a lone quote is not that
    // form, and is left in place rather than taken for half of a pair.
    let cookie = Cookie::parse("a=\"x\"; b=\"open; c=close\"; d=\"\"y\"\"; e=\"");

    assert_eq!(cookie.get("a"), Some("x"));
    assert_eq!(cookie.get("b"), Some("\"open"));
    assert_eq!(cookie.get("c"), Some("close\""));
    assert_eq!(cookie.get("d"), Some("\"y\""), "only the outer pair wraps the value");
    assert_eq!(cookie.get("e"), Some("\""));
}

#[test]
fn a_per_domain_ceiling_of_zero_stores_nothing() {
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 10, max_cookies_per_domain: 0 });
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "b=2"], now);

    assert_eq!(jar.cookie(&target, now), None, "no domain may hold a single cookie");
    assert!(jar.entries.lock().expect("poisoned").is_empty());
}

#[test]
fn a_per_domain_ceiling_is_never_exceeded() {
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 10, max_cookies_per_domain: 2 });
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "b=2", "c=3"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("b=2; c=3"), "the oldest gives way");
}

#[test]
fn a_replaced_cookie_keeps_the_creation_time_of_the_old_one() {
    // RFC 6265 §5.3 step 11.3: the new cookie takes the old one's
    // creation-time; §5.4 step 2: among equal path lengths, earlier
    // creation-times are sent first.
    let jar = CookieJar::new();
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "b=1"], now);
    jar.learn(&target, &["a=2"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=2; b=1"));
}

#[test]
fn a_replacement_takes_no_room_from_other_cookies() {
    // RFC 6265 §5.3 step 11.4: the old cookie is removed, so replacing one
    // with the store at its ceiling must not evict anything else.
    let jar = CookieJar::new().with_limits(soyokaze::CookieLimits { max_cookies: 2, max_cookies_per_domain: 2 });
    let now = Instant::now();
    let target = url("https://example.test/");

    jar.learn(&target, &["a=1", "b=1", "b=2"], now);

    assert_eq!(jar.cookie(&target, now).as_deref(), Some("a=1; b=2"));
}

#[test]
fn only_one_leading_dot_is_dropped_from_a_domain() {
    // RFC 6265 §5.2.3: a leading "." is dropped from the attribute value, the
    // one character and no more.
    let now = Instant::now();
    let host = url("https://www.example.test/");
    let sibling = url("https://api.example.test/");

    let jar = CookieJar::new();
    jar.learn(&host, &["a=1; Domain=.example.test"], now);
    assert_eq!(jar.cookie(&sibling, now).as_deref(), Some("a=1"), "one dot is the same as none");

    // ".example.test" is then the cookie-domain, which www.example.test does
    // not domain-match (§5.1.3), so §5.3 step 6 ignores the cookie.
    let jar = CookieJar::new();
    jar.learn(&host, &["b=1; Domain=..example.test"], now);
    assert_eq!(jar.cookie(&host, now), None);
    assert_eq!(jar.cookie(&sibling, now), None);
}

/// The built-in Public Suffix List follows the list's algorithm
/// (https://publicsuffix.org/list/): a plain rule, a wildcard rule covering
/// one label more, an exception taking priority and losing its leftmost
/// label, and the default rule `*` for a name no rule matches.
#[cfg(feature = "psl")]
#[test]
fn the_built_in_list_follows_the_lists_algorithm() {
    use cookies::{BundledSuffixes, PublicSuffixes};

    const { assert!(BundledSuffixes::AVAILABLE) };
    assert_eq!(BundledSuffixes::public_suffix("www.example.co.uk"), "co.uk");
    assert_eq!(BundledSuffixes::public_suffix("example.com"), "com");
    assert_eq!(BundledSuffixes::public_suffix("victim.github.io"), "github.io", "private-section rules apply to cookies too");
    assert_eq!(BundledSuffixes::public_suffix("a.b.ck"), "b.ck", "*.ck covers one label more");
    assert_eq!(BundledSuffixes::public_suffix("www.ck"), "ck", "!www.ck prevails, less its leftmost label");
    assert_eq!(BundledSuffixes::public_suffix("host.unknowntld"), "unknowntld", "the default rule *");

    let list = BundledSuffixes;
    assert!(list.is_public_suffix("co.uk") && list.is_public_suffix("github.io") && list.is_public_suffix("com"));
    assert!(!list.is_public_suffix("example.co.uk") && !list.is_public_suffix("www.ck") && !list.is_public_suffix(""));
}

/// RFC 6265 §5.3 step 5 with the jar's default list: a `Domain` that is a
/// public suffix is refused, unless it is the request host itself, which
/// then gets a host-only cookie.
#[cfg(feature = "psl")]
#[test]
fn a_new_jar_refuses_a_public_suffix_domain() {
    let now = Instant::now();
    let jar = CookieJar::new();

    jar.learn(&url("https://evil.github.io/"), &["toss=1; Domain=github.io"], now);
    assert_eq!(jar.cookie(&url("https://victim.github.io/"), now), None, "cookie tossing across github.io is refused");

    jar.learn(&url("https://www.example.co.uk/"), &["wide=1; Domain=co.uk", "site=1; Domain=example.co.uk"], now);
    assert_eq!(jar.cookie(&url("https://other.example.co.uk/"), now).as_deref(), Some("site=1"));
}

/// The binary search over the sorted, newline-joined rules finds exactly
/// the lines it holds, at either end and in the middle, and nothing that
/// is only a part of a line.
#[test]
fn the_sorted_rule_search_finds_whole_lines_only() {
    use cookies::BundledSuffixes;

    let sorted = "a\nab\nb.c\nzz";
    for line in ["a", "ab", "b.c", "zz"] {
        assert!(BundledSuffixes::contains(sorted, line), "{line}");
    }
    for absent in ["", "b", "c", "a\nab", "zzz", "0", "~"] {
        assert!(!BundledSuffixes::contains(sorted, absent), "{absent:?}");
    }
    assert!(!BundledSuffixes::contains("", "a"));
    assert!(BundledSuffixes::contains("only", "only"));
}

/// The list's own test data (`test_psl.txt`): `!city.kobe.jp` excepts the
/// name from `*.kobe.jp`, so it is registrable itself.
#[test]
fn a_name_under_an_exception_rule_is_registrable_itself() {
    use soyokaze::cookies::PublicSuffixes;
    let list = cookies::PublicSuffixList::parse("jp\n*.kobe.jp\n!city.kobe.jp\n");
    assert_eq!(list.registrable_domain("city.kobe.jp"), "city.kobe.jp");
    assert_eq!(list.registrable_domain("www.city.kobe.jp"), "city.kobe.jp");
    assert_eq!(list.registrable_domain("a.b.c.kobe.jp"), "b.c.kobe.jp");
    assert_eq!(list.registrable_domain("192.0.2.1"), "192.0.2.1");
}

/// A full jar makes room once per response, not once per cookie: the suffix
/// list is asked about each domain held a bounded number of times however
/// many cookies the response sets.
#[test]
fn making_room_does_not_cost_a_walk_of_the_jar_for_every_cookie() {
    struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl cookies::PublicSuffixes for Counting {
        fn is_public_suffix(&self, domain: &str) -> bool {
            !domain.contains('.')
        }
        fn registrable_domain<'a>(&self, domain: &'a str) -> &'a str {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            domain
        }
    }

    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let limits = cookies::CookieLimits { max_cookies: 100, max_cookies_per_domain: 50 };
    let jar = CookieJar::new().with_limits(limits).with_suffixes(std::sync::Arc::new(Counting(asked.clone())));
    let now = Instant::now();
    for host in 0..100 {
        jar.learn(&url(&format!("https://host{host}.test/")), &["a=1"], now);
    }

    asked.store(0, std::sync::atomic::Ordering::Relaxed);
    let values: Vec<String> = (0..40).map(|index| format!("n{index}=1")).collect();
    jar.learn(&url("https://new.test/"), &values.iter().map(String::as_str).collect::<Vec<_>>(), now);

    let asked = asked.load(std::sync::atomic::Ordering::Relaxed);
    assert!(asked <= 300, "the suffix list was asked {asked} times for 100 cookies held and 40 set");
    let entries = jar.entries.lock().expect("poisoned");
    assert_eq!(entries.len(), 100);
    assert_eq!(entries.last().map(|stored| stored.name.as_str()), Some("n39"), "the newest cookie is kept");
}

/// RFC 6265bis §5.6 takes only WSP, the space and the tab, off a name and a
/// value. Any other whitespace taken off would turn a name a browser lets
/// any origin of the site set into the one a prefix protects.
#[test]
fn only_spaces_and_tabs_are_taken_off_a_cookie_name() {
    for odd in ['\u{a0}', '\u{85}', '\u{2000}', '\u{3000}'] {
        let cookie = Cookie::parse(&format!("{odd}__Host-session=evil; \t__Host-session\t=\t good \t"));
        assert_eq!(cookie.get("__Host-session"), Some("good"), "{odd:?} was taken off the name");
        assert_eq!(cookie.get(&format!("{odd}__Host-session")), Some("evil"));

        let set = SetCookie::parse(&format!("{odd}a=b{odd}; Path=/x{odd}")).expect("the cookie was refused");
        assert_eq!((set.name, set.value, set.path), (format!("{odd}a"), format!("b{odd}"), Some(format!("/x{odd}"))));
    }
}

/// A browser sends back whatever octets it was given, so a pair that is not
/// UTF-8 costs only itself.
#[test]
fn a_cookie_that_is_not_utf8_does_not_hide_the_others() {
    let cookie = Cookie::parse_bytes(b"session=s; pref=caf\xe9; \xff=x; last=1");
    assert_eq!(cookie.get("session"), Some("s"));
    assert_eq!(cookie.get("last"), Some("1"));
    assert_eq!(cookie.get("pref"), None);

    let mut request = soyokaze::Request::new(soyokaze::Method::GET, "/");
    request.headers.append("cookie", &b"session=s; pref=caf\xe9"[..]);
    request.headers.append("cookie", "other=2");
    assert_eq!(request.cookies().get("session"), Some("s"));
    assert_eq!(request.cookies().get("other"), Some("2"));
}

/// Reading a field costs in proportion to its length, however many names a
/// peer puts in it: ten times the pairs may not cost anywhere near a hundred
/// times the time.
#[test]
fn many_cookie_names_do_not_cost_quadratic_time() {
    let field = |pairs: usize| (0..pairs).map(|index| format!("{index:x}=")).collect::<Vec<_>>().join(";");
    let time = |field: &str| {
        (0..5)
            .map(|_| {
                let started = Instant::now();
                assert!(Cookie::parse(field).get("0").is_some());
                started.elapsed()
            })
            .min()
            .expect("no run")
    };

    let (few, many) = (time(&field(4_000)), time(&field(40_000)));
    assert!(many < few * 40, "4,000 pairs took {few:?} and 40,000 took {many:?}");
}
