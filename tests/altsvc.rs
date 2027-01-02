use std::time::{Duration, Instant};

use soyokaze::altsvc::{AltService, AltSvc, AltSvcCache, AltSvcLimits};
use soyokaze::errors::Error;

const ORIGIN: &str = "https://example.com:443";

fn services(value: &str) -> Vec<AltService> {
    match AltSvc::parse(value) {
        Ok(AltSvc::Services(services)) => services,
        other => panic!("{value:?} did not parse as alternatives: {other:?}"),
    }
}

fn service(protocol: &str, host: Option<&str>, port: u16) -> AltService {
    AltService { protocol: protocol.into(), host: host.map(str::to_owned), port, max_age: 86400, persist: false }
}

fn is_protocol_error(result: Result<AltSvc, Error>) -> bool {
    matches!(result, Err(Error::Protocol(_)))
}

// Parsing: RFC 7838 §3 examples.

#[test]
fn two_alternatives_are_read_in_the_order_given() {
    // RFC 7838 §3: `h2="alt.example.com:8000", h2=":443"`; the order is a preference.
    assert_eq!(services("h2=\"alt.example.com:8000\", h2=\":443\""), vec![service("h2", Some("alt.example.com"), 8000), service("h2", None, 443)]);
}

#[test]
fn an_empty_host_means_the_origin_host() {
    // RFC 7838 §3: `h2=":8000"` is the same host on another port.
    assert_eq!(services("h2=\":8000\""), vec![service("h2", None, 8000)]);
}

#[test]
fn ma_sets_the_freshness_in_seconds() {
    let parsed = services("h2=\":8000\"; ma=60");
    assert_eq!(parsed[0].max_age, 60);
}

#[test]
fn freshness_defaults_to_twenty_four_hours() {
    // RFC 7838 §3.1: "If omitted, ... the default value is 86400 (24 hours)."
    assert_eq!(services("h2=\":443\"")[0].max_age, 86400);
}

#[test]
fn ma_and_persist_are_read_together() {
    let parsed = services("h2=\"alt.example.com:443\"; ma=2592000; persist=1");
    assert_eq!(parsed, vec![AltService { protocol: "h2".into(), host: Some("alt.example.com".into()), port: 443, max_age: 2592000, persist: true }]);
}

#[test]
fn persist_other_than_one_is_ignored() {
    // RFC 7838 §3.1: clients MUST ignore persist values other than "1".
    assert!(!services("h2=\":443\"; persist=0")[0].persist);
    assert!(!services("h2=\":443\"; persist=yes")[0].persist);
    assert!(services("h2=\":443\"; persist=\"1\"")[0].persist, "a quoted-string carries the same value");
}

#[test]
fn clear_withdraws_everything() {
    assert_eq!(AltSvc::parse("clear").unwrap(), AltSvc::Clear);
}

#[test]
fn clear_is_case_sensitive() {
    // RFC 7838 §3: clear = %s"clear". `Clear` is just a malformed member.
    assert!(is_protocol_error(AltSvc::parse("Clear")));
    assert!(is_protocol_error(AltSvc::parse("CLEAR")));
}

#[test]
fn clear_with_other_members_is_malformed() {
    // RFC 7838 §3: Alt-Svc = clear / 1#alt-value; clear stands alone.
    assert!(is_protocol_error(AltSvc::parse("clear, h2=\":443\"")));
    assert!(is_protocol_error(AltSvc::parse("h2=\":443\", clear")));
}

#[test]
fn empty_list_elements_are_tolerated() {
    // RFC 9110 §5.6.1.
    assert_eq!(services(" , h2=\":443\" ,, h3=\":443\", "), vec![service("h2", None, 443), service("h3", None, 443)]);
    assert_eq!(AltSvc::parse(", clear ,").unwrap(), AltSvc::Clear);
}

#[test]
fn the_protocol_id_is_percent_decoded() {
    // RFC 7838 §3: "=" is not a tchar, so it travels as %3D.
    assert_eq!(services("w%3D%3D=\":443\"")[0].protocol, "w==");
    // RFC 7838 §3's example: the ALPN id "w=x:y#z".
    assert_eq!(services("w%3Dx%3Ay#z=\":443\"")[0].protocol, "w=x:y#z");
    assert_eq!(services("h3%2d29=\":443\"")[0].protocol, "h3-29", "hex digits in either case");
}

#[test]
fn a_bad_percent_triplet_skips_only_that_alternative() {
    assert_eq!(services("h%G2=\":1\", h2=\":443\""), vec![service("h2", None, 443)]);
    assert_eq!(services("h2%=\":1\", h2=\":443\""), vec![service("h2", None, 443)]);
    assert_eq!(services("h%FF=\":1\", h2=\":443\""), vec![service("h2", None, 443)], "not UTF-8");
}

#[test]
fn quoted_pairs_in_the_authority_are_unescaped() {
    // RFC 9110 §5.6.4: a backslash escapes the next octet.
    assert_eq!(services("h2=\"\\a\\lt.example.com:\\443\"")[0], service("h2", Some("alt.example.com"), 443));
}

#[test]
fn a_comma_inside_the_quoted_authority_does_not_split_the_list() {
    // The authority is invalid, but the comma must not make a second member.
    assert_eq!(services("h2=\"a,b:1\", h3=\":443\""), vec![service("h3", None, 443)]);
}

#[test]
fn an_ipv6_literal_is_read_without_its_brackets() {
    assert_eq!(services("h3=\"[2001:DB8::1]:443\"")[0], service("h3", Some("2001:db8::1"), 443));
}

#[test]
fn a_malformed_ipv6_literal_is_skipped() {
    assert!(is_protocol_error(AltSvc::parse("h3=\"[2001:db8::zz]:443\"")));
    assert!(is_protocol_error(AltSvc::parse("h3=\"2001:db8::1:443\"")), "an IPv6 literal needs brackets");
    assert!(is_protocol_error(AltSvc::parse("h3=\"[::1:443\"")));
}

#[test]
fn host_names_are_lowercased() {
    assert_eq!(services("h2=\"Alt.Example.COM:443\"")[0].host.as_deref(), Some("alt.example.com"));
}

#[test]
fn unknown_parameters_are_ignored() {
    // RFC 7838 §3: unknown parameters MUST be ignored.
    assert_eq!(services("h2=\":443\"; foo=bar; baz=\"q,u;o\"; ma=5")[0].max_age, 5);
}

#[test]
fn parameter_names_are_case_insensitive() {
    // RFC 9110 §5.6.6.
    let parsed = services("h2=\":443\"; MA=7; Persist=1");
    assert_eq!((parsed[0].max_age, parsed[0].persist), (7, true));
}

#[test]
fn whitespace_around_semicolons_is_optional() {
    assert_eq!(services("h2=\":443\";ma=9")[0].max_age, 9);
    assert_eq!(services("h2=\":443\" \t;  ma=9")[0].max_age, 9);
}

#[test]
fn an_oversized_ma_is_read_as_a_very_long_time() {
    assert_eq!(services("h2=\":443\"; ma=99999999999999999999999")[0].max_age, u64::MAX);
}

#[test]
fn a_member_that_is_not_an_alt_value_is_skipped() {
    for bad in [
        "h2",
        "h2=",
        "h2=:443",                 // alt-authority must be a quoted-string
        "h2=\"alt.example.com\"",  // no port
        "h2=\"alt.example.com:\"", // empty port
        "h2=\":65536\"",           // port out of range
        "h2=\":0\"",               // nothing listens on port 0
        "h2=\":44a\"",
        "h2=\"a b:1\"", // not a host
        "h2=\":443\"; ma=-1",
        "h2=\":443\"; ma=1.5",
        "h2=\":443\"; ma",
        "h2=\":443\";",
        "h2=\":443\" junk",
        "h2 =\":443\"",
        "h2=\":4\u{1}43\"", // control octet
        "=\":443\"",
    ] {
        assert_eq!(services(&format!("{bad}, h3=\":443\"")), vec![service("h3", None, 443)], "{bad:?} should be skipped and the next member still read");
    }
}

#[test]
fn a_field_with_no_usable_alternative_is_an_error() {
    // The last case: an unterminated quoted-string runs to the end and takes the next member with it.
    for bad in ["", "   ", ",,", "h2", "h2=\":0\"", "\"", "\\", "h2=\"\\", "clear clear", "h2=\":443, h3=\":443\""] {
        assert!(is_protocol_error(AltSvc::parse(bad)), "{bad:?}");
    }
}

#[test]
fn alternatives_past_the_bound_are_not_read() {
    let field: Vec<String> = (1..=100).map(|port| format!("h2=\":{port}\"")).collect();
    let parsed = services(&field.join(", "));

    assert_eq!(parsed.len(), AltSvc::MAX_ALTERNATIVES);
    assert_eq!(parsed[0].port, 1, "the most preferred are the ones kept");
}

#[test]
fn arbitrary_input_never_panics() {
    let alphabet: &[u8] = b"h2=\":;,\\ \t%3Dma1persist[]9\x01\x7f\xc3\xa9clear";
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;

    for _ in 0..20_000 {
        let mut text = Vec::new();
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for index in 0..(state % 40) {
            let pick = (state.rotate_left(index as u32 * 5) % alphabet.len() as u64) as usize;
            text.push(alphabet[pick]);
        }
        let text = String::from_utf8_lossy(&text);
        let _ = AltSvc::parse(&text);
        for member in AltSvc::members(&text) {
            let _ = AltService::parse(member);
        }
    }
}

// The cache.

#[test]
fn a_learned_alternative_is_found_by_protocol() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h2=\"alt.example.com:8000\", h3=\":443\"").unwrap(), now);

    assert_eq!(cache.lookup(ORIGIN, "h3", now), Some(service("h3", None, 443)));
    assert_eq!(cache.lookup(ORIGIN, "h2", now), Some(service("h2", Some("alt.example.com"), 8000)));
    assert_eq!(cache.lookup(ORIGIN, "h2c", now), None);
    assert_eq!(cache.lookup("https://other.example:443", "h3", now), None);
}

#[test]
fn lookup_prefers_the_first_listed() {
    // RFC 7838 §3: the order of alternatives is the server's preference.
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\"a.example.com:1\", h3=\"b.example.com:2\"").unwrap(), now);

    assert_eq!(cache.lookup(ORIGIN, "h3", now).unwrap().port, 1);
}

#[test]
fn a_new_field_replaces_what_was_known() {
    // RFC 7838 §3: a new field replaces all previously cached alternatives for the origin.
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h2=\":8000\", h3=\":443\"").unwrap(), now);
    cache.learn(ORIGIN, &AltSvc::parse("h2=\":9000\"").unwrap(), now);

    assert_eq!(cache.lookup(ORIGIN, "h3", now), None, "h3 was not in the newer field");
    assert_eq!(cache.lookup(ORIGIN, "h2", now).unwrap().port, 9000);
}

#[test]
fn clear_removes_every_alternative_of_the_origin() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"").unwrap(), now);
    cache.learn("https://other.example:443", &AltSvc::parse("h3=\":443\"").unwrap(), now);
    cache.learn(ORIGIN, &AltSvc::Clear, now);

    assert_eq!(cache.lookup(ORIGIN, "h3", now), None);
    assert!(cache.lookup("https://other.example:443", "h3", now).is_some(), "other origins are untouched");
    assert_eq!(cache.len(), 1);
}

#[test]
fn an_alternative_expires_after_max_age() {
    // RFC 7838 §3.1: ma is the number of seconds since the response was generated.
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"; ma=60").unwrap(), now);

    assert!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(59)).is_some());
    assert_eq!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(60)), None);
}

#[test]
fn the_default_freshness_is_a_day() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"").unwrap(), now);

    assert!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(86399)).is_some());
    assert_eq!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(86400)), None);
}

#[test]
fn an_expired_alternative_does_not_hide_a_fresh_one() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\"a.example.com:1\"; ma=10, h3=\"b.example.com:2\"; ma=100").unwrap(), now);

    assert_eq!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(50)).unwrap().port, 2);
}

#[test]
fn ma_zero_is_not_stored() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"; ma=0").unwrap(), now);

    assert!(cache.is_empty());
    assert_eq!(cache.lookup(ORIGIN, "h3", now), None);
}

#[test]
fn a_huge_ma_does_not_overflow_the_clock() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"; ma=18446744073709551615").unwrap(), now);

    assert!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(AltSvcCache::MAX_AGE - 1)).is_some());
    assert_eq!(cache.lookup(ORIGIN, "h3", now + Duration::from_secs(AltSvcCache::MAX_AGE)), None, "shortened to MAX_AGE");
}

#[test]
fn forget_removes_one_alternative() {
    // RFC 7838 §2.4: a client stops using an alternative that fails it.
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\"a.example.com:1\", h3=\"b.example.com:2\"").unwrap(), now);
    let broken = cache.lookup(ORIGIN, "h3", now).unwrap();
    cache.forget(ORIGIN, &broken);

    assert_eq!(cache.lookup(ORIGIN, "h3", now).unwrap().port, 2);

    cache.forget(ORIGIN, &service("h3", Some("b.example.com"), 2));
    assert!(cache.is_empty(), "an origin left with nothing is dropped");
}

#[test]
fn a_network_change_keeps_only_persistent_alternatives() {
    // RFC 7838 §3.1: persist=1 alternatives are not cleared on a network change.
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"; persist=1, h2=\":8443\"").unwrap(), now);
    cache.learn("https://other.example:443", &AltSvc::parse("h3=\":443\"").unwrap(), now);
    cache.network_changed();

    assert!(cache.lookup(ORIGIN, "h3", now).is_some());
    assert_eq!(cache.lookup(ORIGIN, "h2", now), None);
    assert_eq!(cache.len(), 1);
}

#[test]
fn prune_drops_expired_origins() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"; ma=10").unwrap(), now);
    cache.learn("https://other.example:443", &AltSvc::parse("h3=\":443\"; ma=100").unwrap(), now);
    cache.prune(now + Duration::from_secs(10));

    assert_eq!(cache.len(), 1);
}

#[test]
fn clear_empties_the_cache() {
    let cache = AltSvcCache::new();
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"").unwrap(), now);
    cache.clear();

    assert!(cache.is_empty());
}

#[test]
fn only_max_per_origin_alternatives_are_kept() {
    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 4, max_per_origin: 2 });
    let now = Instant::now();
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":1\", h2=\":2\", h3=\":3\"").unwrap(), now);

    cache.forget(ORIGIN, &service("h3", None, 1));
    assert_eq!(cache.lookup(ORIGIN, "h3", now), None, "the third alternative was never kept");
    assert!(cache.lookup(ORIGIN, "h2", now).is_some());
}

#[test]
fn a_full_cache_evicts_the_soonest_expiring_origin() {
    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 2, max_per_origin: 8 });
    let now = Instant::now();
    cache.learn("https://a.example:443", &AltSvc::parse("h3=\":443\"; ma=100").unwrap(), now);
    cache.learn("https://b.example:443", &AltSvc::parse("h3=\":443\"; ma=10").unwrap(), now);
    cache.learn("https://c.example:443", &AltSvc::parse("h3=\":443\"; ma=50").unwrap(), now);

    assert_eq!(cache.len(), 2);
    assert!(cache.lookup("https://a.example:443", "h3", now).is_some());
    assert_eq!(cache.lookup("https://b.example:443", "h3", now), None);
    assert!(cache.lookup("https://c.example:443", "h3", now).is_some());
}

#[test]
fn a_full_cache_drops_expired_origins_before_evicting() {
    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 2, max_per_origin: 8 });
    let now = Instant::now();
    cache.learn("https://a.example:443", &AltSvc::parse("h3=\":443\"; ma=10").unwrap(), now);
    cache.learn("https://b.example:443", &AltSvc::parse("h3=\":443\"; ma=1000").unwrap(), now);
    let later = now + Duration::from_secs(20);
    cache.learn("https://c.example:443", &AltSvc::parse("h3=\":443\"; ma=5").unwrap(), later);

    assert!(cache.lookup("https://b.example:443", "h3", later).is_some());
    assert!(cache.lookup("https://c.example:443", "h3", later).is_some());
}

#[test]
fn relearning_a_known_origin_in_a_full_cache_evicts_nothing() {
    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 2, max_per_origin: 8 });
    let now = Instant::now();
    cache.learn("https://a.example:443", &AltSvc::parse("h3=\":443\"; ma=10").unwrap(), now);
    cache.learn("https://b.example:443", &AltSvc::parse("h3=\":443\"; ma=100").unwrap(), now);
    cache.learn("https://b.example:443", &AltSvc::parse("h3=\":443\"; ma=200").unwrap(), now);

    assert_eq!(cache.len(), 2);
}

#[test]
fn a_cache_with_no_room_stores_nothing() {
    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 0, max_per_origin: 8 });
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"").unwrap(), Instant::now());
    assert!(cache.is_empty());

    let cache = AltSvcCache::new().with_limits(AltSvcLimits { max_origins: 8, max_per_origin: 0 });
    cache.learn(ORIGIN, &AltSvc::parse("h3=\":443\"").unwrap(), Instant::now());
    assert!(cache.is_empty());
}

#[test]
fn the_default_limits_are_documented_values() {
    assert_eq!(AltSvcLimits::default(), AltSvcLimits { max_origins: AltSvcLimits::MAX_ORIGINS, max_per_origin: AltSvcLimits::MAX_PER_ORIGIN });
}

#[test]
fn the_cache_is_shared_across_threads() {
    let cache = std::sync::Arc::new(AltSvcCache::new());
    let now = Instant::now();
    let handles: Vec<_> = (0..4)
        .map(|index| {
            let cache = cache.clone();
            std::thread::spawn(move || cache.learn(&format!("https://{index}.example:443"), &AltSvc::parse("h3=\":443\"").unwrap(), now))
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(cache.len(), 4);
}

/// RFC 7838 §3.1: freshness counts from when the response was generated;
/// its example has `ma=60` beside `Age: 30` fresh for 30 seconds more.
#[test]
fn an_alternatives_freshness_is_less_by_the_age_of_the_response() {
    let aged = |age| match AltSvc::parse("h3=\":443\"; ma=60").expect("parse").aged(age) {
        AltSvc::Services(services) => services[0].max_age,
        AltSvc::Clear => panic!("cleared"),
    };
    assert_eq!((aged(0), aged(30), aged(60), aged(u64::MAX)), (60, 30, 0, 0));
}
