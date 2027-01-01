use soyokaze::Error;
use soyokaze::auth::{Challenge, Credentials, Digest, DigestAlgorithm};

const MUFASA_NONCE: &str = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
const MUFASA_OPAQUE: &str = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS";
const MUFASA_CNONCE: &str = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

/// The two challenges of RFC 7616 §3.9.1, as one field value.
fn mufasa_challenges() -> Vec<Challenge> {
    Challenge::parse_all(&format!(
        "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"{MUFASA_NONCE}\", opaque=\"{MUFASA_OPAQUE}\", \
         Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=MD5, nonce=\"{MUFASA_NONCE}\", opaque=\"{MUFASA_OPAQUE}\""
    ))
}

fn mufasa() -> Credentials {
    Credentials::new("Mufasa", "Circle of Life")
}

/// The parameters of an `Authorization` value, read back with the same
/// grammar (RFC 9110 §11.4: credentials share the challenge syntax).
fn directives(value: &str) -> Challenge {
    let mut read = Challenge::parse_all(value);
    assert_eq!(read.len(), 1, "{value}");
    read.remove(0)
}

fn is_invalid<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Invalid(_)))
}

fn is_protocol<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Protocol(_)))
}

// --- Basic (RFC 7617) ---

#[test]
fn the_rfc_7617_basic_example_is_reproduced() {
    // RFC 7617 §2.
    assert_eq!(Credentials::new("Aladdin", "open sesame").basic().unwrap(), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
}

#[test]
fn basic_credentials_are_sent_as_utf_8() {
    // RFC 7617 §2.1: user "test", password "123£" with charset="UTF-8".
    assert_eq!(Credentials::new("test", "123\u{a3}").basic().unwrap(), "Basic dGVzdDoxMjPCow==");
}

#[test]
fn a_basic_user_name_with_a_colon_is_refused() {
    // RFC 7617 §2: "a user-id containing a colon character is invalid".
    assert!(is_invalid(Credentials::new("Alad:din", "open sesame").basic()));
}

#[test]
fn a_colon_in_a_basic_password_is_kept() {
    // RFC 7617 §2: text after the first colon is part of the password.
    assert_eq!(Credentials::new("a", "b:c").basic().unwrap(), "Basic YTpiOmM=");
}

#[test]
fn control_characters_in_basic_credentials_are_refused() {
    // RFC 7617 §2: the user-id and password MUST NOT contain any CTL.
    assert!(is_invalid(Credentials::new("Aladdin\r\n", "x").basic()));
    assert!(is_invalid(Credentials::new("Aladdin", "open\0sesame").basic()));
    assert!(is_invalid(Credentials::new("Aladdin", "open\x7fsesame").basic()));
}

#[test]
fn credentials_do_not_show_the_password_when_debugged() {
    let shown = format!("{:?}", Credentials::new("Aladdin", "open sesame"));
    assert!(shown.contains("Aladdin"));
    assert!(!shown.contains("open sesame"));
}

// --- Challenge parsing (RFC 9110 §11) ---

#[test]
fn the_rfc_9110_example_reads_as_two_challenges() {
    // RFC 9110 §11.6.1.
    let challenges = Challenge::parse_all(
        "Basic realm=\"simple\", Newauth realm=\"apps\",\n                 type=1, title=\"Login to \\\"apps\\\"\"".replace('\n', "").as_str(),
    );
    assert_eq!(challenges.len(), 2);
    assert_eq!(challenges[0].scheme, "basic");
    assert_eq!(challenges[0].param("realm"), Some("simple"));
    assert_eq!(challenges[1].scheme, "newauth");
    assert_eq!(challenges[1].param("realm"), Some("apps"));
    assert_eq!(challenges[1].param("type"), Some("1"));
    assert_eq!(challenges[1].param("title"), Some("Login to \"apps\""));
}

#[test]
fn a_quoted_realm_is_unescaped() {
    // RFC 9110 §5.6.4: the backslash of a quoted-pair is removed.
    let challenges = Challenge::parse_all(r#"Basic realm="a \"b\" \\ c\d""#);
    assert_eq!(challenges[0].param("realm"), Some(r#"a "b" \ cd"#));
}

#[test]
fn schemes_and_parameter_names_are_case_insensitive() {
    // RFC 9110 §11.1 and §11.2.
    let challenges = Challenge::parse_all("BASIC REALM=\"x\"");
    assert_eq!(challenges[0].scheme, "basic");
    assert_eq!(challenges[0].param("realm"), Some("x"));
    assert_eq!(challenges[0].param("Realm"), Some("x"));
}

#[test]
fn whitespace_around_the_equals_sign_is_allowed() {
    // RFC 9110 §11.2: auth-param = token BWS "=" BWS ( token / quoted-string ).
    let challenges = Challenge::parse_all("Basic realm = \"x\" , charset\t=\tUTF-8");
    assert_eq!(challenges[0].param("realm"), Some("x"));
    assert_eq!(challenges[0].param("charset"), Some("UTF-8"));
}

#[test]
fn empty_list_elements_are_ignored() {
    // RFC 9110 §5.6.1.
    let challenges = Challenge::parse_all(", ,Basic realm=\"x\", , charset=UTF-8,, Digest realm=\"y\", nonce=\"n\" ,");
    assert_eq!(challenges.len(), 2);
    assert_eq!(challenges[0].params, vec![("realm".to_string(), "x".to_string()), ("charset".to_string(), "UTF-8".to_string())]);
    assert_eq!(challenges[1].scheme, "digest");
    assert_eq!(challenges[1].param("nonce"), Some("n"));
}

#[test]
fn a_challenge_may_carry_a_token68() {
    // RFC 9110 §11.2: token68, padding included.
    let challenges = Challenge::parse_all("Negotiate YII+/a==, Basic realm=\"x\", Bare");
    assert_eq!(challenges.len(), 3);
    assert_eq!(challenges[0].scheme, "negotiate");
    assert_eq!(challenges[0].token68.as_deref(), Some("YII+/a=="));
    assert!(challenges[0].params.is_empty());
    assert_eq!(challenges[1].param("realm"), Some("x"));
    assert_eq!(challenges[2].scheme, "bare");
    assert!(challenges[2].token68.is_none() && challenges[2].params.is_empty());
}

#[test]
fn a_malformed_challenge_is_skipped_and_the_others_kept() {
    // A parameter without a value breaks its challenge only.
    let challenges = Challenge::parse_all("Digest realm=, nonce=\"n\", Basic realm=\"x\"");
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].scheme, "basic");

    // A token68 followed by parameters is neither form.
    let challenges = Challenge::parse_all("Foo abc==, realm=\"x\", Basic realm=\"y\"");
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].param("realm"), Some("y"));
}

#[test]
fn a_parameter_given_twice_makes_the_challenge_malformed() {
    // RFC 9110 §11.2: each parameter name MUST only occur once per challenge.
    let challenges = Challenge::parse_all("Digest realm=\"a\", realm=\"b\", nonce=\"n\", Basic realm=\"x\"");
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].scheme, "basic");
}

#[test]
fn an_unterminated_quoted_string_is_malformed() {
    assert!(Challenge::parse_all("Basic realm=\"never closed").is_empty());
}

#[test]
fn a_control_character_in_a_quoted_string_is_malformed() {
    // RFC 9110 §5.6.4: qdtext excludes control characters but HTAB.
    assert!(Challenge::parse_all("Basic realm=\"a\rb\"").is_empty());
    assert_eq!(Challenge::parse_all("Basic realm=\"a\tb\"")[0].param("realm"), Some("a\tb"));
}

#[test]
fn the_number_of_challenges_and_parameters_is_bounded() {
    let many = vec!["Basic realm=\"x\""; Challenge::MAX_CHALLENGES * 4].join(", ");
    assert_eq!(Challenge::parse_all(&many).len(), Challenge::MAX_CHALLENGES);

    let params: Vec<String> = (0..=Challenge::MAX_PARAMS).map(|index| format!("p{index}=v")).collect();
    assert!(Challenge::parse_all(&format!("Foo {}", params.join(", "))).is_empty());
}

#[test]
fn malformed_input_never_panics() {
    let pieces = ["Basic", "Digest", " ", "\t", ",", "=", "\"", "\\", "realm", "abc==", "/", "\u{e4}", "\r", "\0", "x=\"", "\\\""];
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..20_000 {
        let mut input = String::new();
        for _ in 0..(state % 12) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            input.push_str(pieces[(state % pieces.len() as u64) as usize]);
        }
        for challenge in Challenge::parse_all(&input) {
            let _ = Digest::from_challenge(&challenge);
        }
        let _ = Challenge::preferred(&Challenge::parse_all(&input));
        state = state.wrapping_add(1);
    }
}

// --- Digest (RFC 7616) ---

#[test]
fn the_rfc_7616_sha256_example_is_reproduced() {
    // RFC 7616 §3.9.1, SHA-256.
    let challenges = mufasa_challenges();
    assert_eq!(challenges.len(), 2);

    let digest = Digest::from_challenge(&challenges[0]).unwrap();
    assert_eq!(digest.algorithm, DigestAlgorithm::SHA256);
    let value = digest.authorization(&mufasa(), "GET", "/dir/index.html", 1, MUFASA_CNONCE).unwrap();

    let sent = directives(&value);
    assert_eq!(sent.scheme, "digest");
    assert_eq!(sent.param("username"), Some("Mufasa"));
    assert_eq!(sent.param("realm"), Some("http-auth@example.org"));
    assert_eq!(sent.param("uri"), Some("/dir/index.html"));
    assert_eq!(sent.param("nonce"), Some(MUFASA_NONCE));
    assert_eq!(sent.param("cnonce"), Some(MUFASA_CNONCE));
    assert_eq!(sent.param("opaque"), Some(MUFASA_OPAQUE));
    assert_eq!(sent.param("response"), Some("753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"));

    // RFC 7616 §3.4: algorithm, qop and nc are tokens, the rest quoted.
    assert!(value.contains("algorithm=SHA-256"), "{value}");
    assert!(value.contains("nc=00000001"), "{value}");
    assert!(value.contains("qop=auth"), "{value}");
    assert!(value.contains("username=\"Mufasa\""), "{value}");
    assert!(value.contains("uri=\"/dir/index.html\""), "{value}");
    assert!(value.contains(&format!("cnonce=\"{MUFASA_CNONCE}\"")), "{value}");
    assert!(value.contains("response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\""), "{value}");
}

#[test]
fn the_rfc_7616_md5_example_is_reproduced() {
    // RFC 7616 §3.9.1, MD5.
    let digest = Digest::from_challenge(&mufasa_challenges()[1]).unwrap();
    assert_eq!(digest.algorithm, DigestAlgorithm::MD5);
    let value = digest.authorization(&mufasa(), "GET", "/dir/index.html", 1, MUFASA_CNONCE).unwrap();

    let sent = directives(&value);
    assert_eq!(sent.param("response"), Some("8ca523f5e9506fed4657c9700eebdbec"));
    assert_eq!(sent.param("algorithm"), Some("MD5"));
    assert_eq!(sent.param("qop"), Some("auth"));
    assert_eq!(sent.param("nc"), Some("00000001"));
    assert!(value.starts_with("Digest username=\"Mufasa\""), "{value}");
}

#[test]
fn the_nonce_count_is_eight_lowercase_hex_digits() {
    // RFC 7616 §3.4: nc is the hexadecimal count, e.g. "00000001".
    let digest = Digest::from_challenge(&mufasa_challenges()[1]).unwrap();
    let value = digest.authorization(&mufasa(), "GET", "/", 0xabc, MUFASA_CNONCE).unwrap();
    assert_eq!(directives(&value).param("nc"), Some("00000abc"));
}

#[test]
fn sha256_is_preferred_over_md5_and_md5_over_basic() {
    let challenges = Challenge::parse_all(
        "Basic realm=\"x\", Digest realm=\"r\", nonce=\"n\", qop=\"auth\", Digest realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm=SHA-256-sess",
    );
    assert_eq!(Challenge::preferred(&challenges).unwrap().param("algorithm"), Some("SHA-256-sess"));

    let challenges = Challenge::parse_all("Basic realm=\"x\", Digest realm=\"r\", nonce=\"n\", algorithm=md5-sess, qop=auth");
    assert_eq!(Challenge::preferred(&challenges).unwrap().scheme, "digest");

    let challenges = mufasa_challenges();
    assert_eq!(Challenge::preferred(&challenges).unwrap().param("algorithm"), Some("SHA-256"));

    let challenges = Challenge::parse_all("Newauth realm=\"x\", Basic realm=\"y\"");
    assert_eq!(Challenge::preferred(&challenges).unwrap().scheme, "basic");
}

#[test]
fn digest_challenges_that_cannot_be_answered_are_passed_over() {
    let challenges = Challenge::parse_all(
        "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256, Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\", Digest nonce=\"n\", Basic realm=\"b\"",
    );
    assert_eq!(challenges.len(), 4);
    assert_eq!(Challenge::preferred(&challenges).unwrap().scheme, "basic");
    assert!(Challenge::preferred(&Challenge::parse_all("Newauth realm=\"x\"")).is_none());
}

#[test]
fn a_missing_algorithm_means_md5() {
    // RFC 7616 §3.3: "If this is not present, it is assumed to be "MD5"".
    let challenge = &Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")[0];
    assert_eq!(Digest::from_challenge(challenge).unwrap().algorithm, DigestAlgorithm::MD5);
}

#[test]
fn algorithm_names_are_case_insensitive() {
    assert_eq!(DigestAlgorithm::parse("sha-256"), Some(DigestAlgorithm::SHA256));
    assert_eq!(DigestAlgorithm::parse("SHA-256-SESS"), Some(DigestAlgorithm::SHA256Sess));
    assert_eq!(DigestAlgorithm::parse("md5-Sess"), Some(DigestAlgorithm::MD5Sess));
    assert_eq!(DigestAlgorithm::parse("MD5"), Some(DigestAlgorithm::MD5));
    assert_eq!(DigestAlgorithm::parse("SHA-512-256"), None);
    assert_eq!(DigestAlgorithm::parse("SHA-1"), None);
    assert_eq!(DigestAlgorithm::SHA256Sess.name(), "SHA-256-sess");
    assert_eq!(DigestAlgorithm::MD5Sess.name(), "MD5-sess");
}

#[test]
fn a_digest_challenge_without_realm_or_nonce_is_refused() {
    // RFC 7616 §3.3: realm and nonce are required.
    assert!(is_protocol(Digest::from_challenge(&Challenge::parse_all("Digest nonce=\"n\"")[0])));
    assert!(is_protocol(Digest::from_challenge(&Challenge::parse_all("Digest realm=\"r\"")[0])));
}

#[test]
fn an_unsupported_algorithm_or_qop_is_refused() {
    assert!(is_protocol(Digest::from_challenge(&Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256")[0])));
    assert!(is_protocol(Digest::from_challenge(&Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"")[0])));
    assert!(is_protocol(Digest::from_challenge(&Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", algorithm=MD5-sess")[0])));
    assert!(is_invalid(Digest::from_challenge(&Challenge::parse_all("Basic realm=\"r\", nonce=\"n\"")[0])));
}

#[test]
fn unknown_qop_values_are_ignored() {
    // RFC 7616 §3.3: "Unrecognized options MUST be ignored."
    let challenge = &Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", qop=\"future, AUTH\"")[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    let value = digest.authorization(&mufasa(), "GET", "/", 1, "c").unwrap();
    assert_eq!(directives(&value).param("qop"), Some("auth"));
}

#[test]
fn userhash_stale_and_charset_are_read() {
    let challenge = &Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", qop=auth, userhash=TRUE, stale=true, charset=UTF-8")[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    assert!(digest.userhash && digest.stale);
    assert_eq!(digest.charset.as_deref(), Some("UTF-8"));

    let challenge = &Challenge::parse_all("Digest realm=\"r\", nonce=\"n\", stale=false")[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    assert!(!digest.userhash && !digest.stale);
}

#[test]
fn a_hashed_user_name_is_sent_with_userhash_true() {
    // RFC 7616 §3.4.4: username = H(unq(username) ":" unq(realm)), and the
    // response is computed from the plain name. The names, realm and
    // password are §3.9.2's; the algorithm is SHA-256 rather than
    // SHA-512-256, so the expected hash is H("Jäsøn Doe:api@example.org")
    // with SHA-256, computed from that formula outside this crate.
    let challenge = &Challenge::parse_all(
        "Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-256, nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", \
         opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true",
    )[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    let credentials = Credentials::new("J\u{e4}s\u{f8}n Doe", "Secret, or not?");
    let value = digest.authorization(&credentials, "GET", "/doe.json", 1, "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v").unwrap();

    let sent = directives(&value);
    assert_eq!(sent.param("username"), Some("5a1a8a47df5c298551b9b42ba9b05835174a5bd7d511ff7fe9191d8e946fc4e7"));
    assert_eq!(sent.param("userhash"), Some("true"));
    assert!(sent.param("username*").is_none());

    // The response does not depend on whether the name is hashed (§3.9.2
    // prints the same response for both forms).
    let plain = Digest { userhash: false, ..digest.clone() };
    let unhashed = plain.authorization(&credentials, "GET", "/doe.json", 1, "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v").unwrap();
    assert_eq!(directives(&unhashed).param("response"), sent.param("response"));
}

#[test]
fn a_non_ascii_user_name_is_sent_as_username_star() {
    // RFC 7616 §3.4 and §3.9.2: username*=UTF-8''J%C3%A4s%C3%B8n%20Doe.
    let challenge = &Challenge::parse_all("Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-256, nonce=\"n\"")[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    let value = digest.authorization(&Credentials::new("J\u{e4}s\u{f8}n Doe", "Secret, or not?"), "GET", "/doe.json", 1, "c").unwrap();
    assert!(value.starts_with("Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, "), "{value}");
    // Sending both username and username* MUST be treated as an error (§3.4).
    assert!(!value.contains("username=\""), "{value}");
}

#[test]
fn quotes_and_backslashes_in_directives_are_escaped() {
    // RFC 9110 §5.6.4; the hash is over the unquoted values (RFC 7616 §3.4.5).
    let challenge = &Challenge::parse_all(r#"Digest realm="a \"b\" \\c", nonce="n", qop=auth"#)[0];
    let digest = Digest::from_challenge(challenge).unwrap();
    assert_eq!(digest.realm, r#"a "b" \c"#);
    let value = digest.authorization(&Credentials::new("x\"y", "p"), "GET", "/", 1, "c").unwrap();
    assert!(value.contains(r#"realm="a \"b\" \\c""#), "{value}");
    assert!(value.contains(r#"username="x\"y""#), "{value}");
    assert_eq!(directives(&value).param("username"), Some("x\"y"));
}

#[test]
fn a_challenge_without_qop_is_answered_the_rfc_2069_way() {
    // RFC 2069 §2.1.2 (kept by RFC 2617 §3.2.2.1): without qop the response
    // is KD(H(A1), nonce ":" H(A2)) and no nc, cnonce or qop is sent. The
    // inputs are RFC 2069 §2.4's; the expected response is that formula over
    // them, computed outside this crate.
    let challenge =
        &Challenge::parse_all("Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
            [0];
    let digest = Digest::from_challenge(challenge).unwrap();
    let value = digest.authorization(&Credentials::new("Mufasa", "CircleOfLife"), "GET", "/dir/index.html", 1, "ignored").unwrap();
    let sent = directives(&value);
    assert_eq!(sent.param("response"), Some("1949323746fe6a43ef61f9606e7febea"));
    assert!(sent.param("nc").is_none() && sent.param("cnonce").is_none() && sent.param("qop").is_none(), "{value}");
}

#[test]
fn session_algorithms_mix_the_nonces_into_a1() {
    // RFC 7616 §3.4.2: A1 = H(user ":" realm ":" passwd) ":" nonce ":" cnonce.
    // The expected values are that formula over the §3.9.1 inputs, computed
    // outside this crate.
    let base = Digest::from_challenge(&mufasa_challenges()[0]).unwrap();
    for (algorithm, expected) in [
        (DigestAlgorithm::SHA256Sess, "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7"),
        (DigestAlgorithm::MD5Sess, "e783283f46242139c486a698fec7211d"),
    ] {
        let digest = Digest { algorithm, ..base.clone() };
        let value = digest.authorization(&mufasa(), "GET", "/dir/index.html", 1, MUFASA_CNONCE).unwrap();
        assert_eq!(directives(&value).param("response"), Some(expected), "{}", algorithm.name());
        assert!(value.contains(&format!("algorithm={},", algorithm.name())), "{value}");
    }
}

#[test]
fn arguments_that_cannot_be_sent_are_refused() {
    let digest = Digest::from_challenge(&mufasa_challenges()[0]).unwrap();
    assert!(is_invalid(digest.authorization(&mufasa(), "GE T", "/", 1, "c")));
    assert!(is_invalid(digest.authorization(&mufasa(), "GET", "/\r\n", 1, "c")));
    assert!(is_invalid(digest.authorization(&mufasa(), "GET", "/", 0, "c")));
    assert!(is_invalid(digest.authorization(&mufasa(), "GET", "/", 1, "")));
    assert!(is_invalid(digest.authorization(&mufasa(), "GET", "/", 1, "c d")));
    assert!(is_invalid(digest.authorization(&Credentials::new("a\nb", "p"), "GET", "/", 1, "c")));
    assert!(is_invalid(digest.authorization(&Credentials::new("\u{e4}\n", "p"), "GET", "/", 1, "c")));

    // A user name that cannot be quoted is fine once it is hashed.
    let hashed = Digest { userhash: true, ..digest.clone() };
    assert!(hashed.authorization(&Credentials::new("a\nb", "p"), "GET", "/", 1, "c").is_ok());

    let realm = Digest { realm: "a\nb".into(), ..digest };
    assert!(is_invalid(realm.authorization(&mufasa(), "GET", "/", 1, "c")));
}

#[test]
fn a_cnonce_is_fresh_lowercase_hex() {
    let first = Digest::cnonce().unwrap();
    let second = Digest::cnonce().unwrap();
    assert_eq!(first.len(), Digest::CNONCE_SIZE * 2);
    assert!(first.bytes().all(|octet| matches!(octet, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(first, second);
}
