//! The command line is read as curl 8.24 reads it (`src/tool_getparam.c`,
//! `src/tool_parsecfg.c`, `src/var.c`, `src/tool_urlglob.c`). Each
//! expectation is what curl's source and manual say, not what this
//! implementation happens to do.

use soyocurl::glob::URLGlob;
use soyocurl::numbers::Numbers;
use soyocurl::operation::{FailMode, FollowMode, HTTPChoice, Invocation, ProxyKind, RequestKind};
use soyocurl::options::{ArgumentKind, OptionSpec};
use soyocurl::parameters::{ConfigFile, ParameterError, Parameters};

fn parse(words: &[&str]) -> Result<Invocation, ParameterError> {
    let mut invocation = Invocation::new();
    let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    Parameters::parse(&words, &mut invocation).map(|()| invocation).map_err(|failure| failure.error)
}

#[test]
fn the_option_table_is_sorted_and_names_are_unique() {
    let names: Vec<&str> = OptionSpec::ALL.iter().map(|spec| spec.name).collect();
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(names, sorted);
}

#[test]
fn every_curl_option_is_known() {
    // A sample across curl's categories, each of which curl 8.24 accepts.
    for name in [
        "abstract-unix-socket",
        "alt-svc",
        "aws-sigv4",
        "ca-native",
        "compressed-ssh",
        "connect-to",
        "data-urlencode",
        "doh-url",
        "ech",
        "etag-compare",
        "fail-with-body",
        "ftp-pasv",
        "happy-eyeballs-timeout-ms",
        "haproxy-protocol",
        "hsts",
        "http3-only",
        "ipfs-gateway",
        "json",
        "keepalive-cnt",
        "mail-rcpt",
        "mptcp",
        "noproxy",
        "out-null",
        "parallel-max-host",
        "proxy-tls13-ciphers",
        "rate",
        "remove-on-error",
        "retry-all-errors",
        "sigalgs",
        "skip-existing",
        "ssl-sessions",
        "tftp-blksize",
        "tls-earlydata",
        "trace-ids",
        "upload-flags",
        "url-query",
        "variable",
        "vlan-priority",
        "write-out",
        "xattr",
    ] {
        assert!(OptionSpec::long(name).is_some(), "--{} is a curl option", name);
    }
    assert_eq!(OptionSpec::ALL.len(), 284);
}

#[test]
fn single_letters_map_to_their_long_options() {
    for (letter, name) in [
        ('d', "data"),
        ('H', "header"),
        ('L', "location"),
        ('o', "output"),
        ('O', "remote-name"),
        ('s', "silent"),
        ('S', "show-error"),
        ('X', "request"),
        ('#', "progress-bar"),
        ('0', "http1.0"),
        (':', "next"),
        ('N', "buffer"),
        ('i', "show-headers"),
        ('q', "disable"),
    ] {
        assert_eq!(OptionSpec::short(letter).map(|spec| spec.name), Some(name));
    }
}

#[test]
fn names_are_not_abbreviated() {
    assert_eq!(parse(&["--loc", "http://x"]).err(), Some(ParameterError::OptionUnknown));
}

#[test]
fn single_letters_run_together_and_take_an_attached_argument() {
    let invocation = parse(&["-sSLfo", "out", "http://x"]).unwrap();
    assert!(invocation.global.silent && invocation.global.show_error);
    let operation = &invocation.operations[0];
    assert_eq!(operation.follow, FollowMode::All);
    assert_eq!(operation.fail, FailMode::WithoutBody);
    assert_eq!(operation.targets[0].output.as_deref(), Some("out"));
    let attached = parse(&["-ofile", "http://x"]).unwrap();
    assert_eq!(attached.operations[0].targets[0].output.as_deref(), Some("file"));
}

#[test]
fn a_long_option_takes_its_argument_after_an_equals_sign() {
    let invocation = parse(&["--user-agent=agent/1", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].user_agent.as_deref(), Some("agent/1"));
}

#[test]
fn no_turns_a_boolean_off_and_is_refused_elsewhere() {
    let invocation = parse(&["--location", "--no-location", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].follow, FollowMode::None);
    assert_eq!(parse(&["--no-output", "x"]).err(), Some(ParameterError::NoPrefix));
}

#[test]
fn a_negative_option_letter_turns_it_off() {
    // -N is --no-buffer (ARG_NO): the letter disables.
    let invocation = parse(&["-N", "http://x"]).unwrap();
    assert!(!invocation.operations[0].buffer);
}

#[test]
fn a_missing_argument_is_refused() {
    assert_eq!(parse(&["http://x", "-o"]).err(), Some(ParameterError::RequiresParameter));
}

#[test]
fn a_double_dash_ends_the_options() {
    let invocation = parse(&["--", "-not-an-option"]).unwrap();
    assert_eq!(invocation.operations[0].targets[0].url.as_deref(), Some("-not-an-option"));
}

#[test]
fn outputs_pair_with_urls_in_order() {
    let invocation = parse(&["http://a", "-o", "one", "http://b", "-O", "http://c"]).unwrap();
    let targets = &invocation.operations[0].targets;
    assert_eq!(targets[0].output.as_deref(), Some("one"));
    assert!(targets[1].remote_name);
    assert!(!targets[2].output_set);
}

#[test]
fn data_options_are_joined_with_ampersands_but_json_is_not() {
    let invocation = parse(&["-d", "a=1", "--data-raw", "@b", "--data-urlencode", "c=d e", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].post_data.as_deref(), Some(&b"a=1&@b&c=d+e"[..]));
    assert_eq!(invocation.operations[0].request, RequestKind::Post);
    let json = parse(&["--json", "{\"a\":", "--json", "1}", "http://x"]).unwrap();
    assert_eq!(json.operations[0].post_data.as_deref(), Some(&b"{\"a\":1}"[..]));
    assert!(json.operations[0].json);
}

#[test]
fn two_request_kinds_are_refused() {
    assert_eq!(parse(&["-I", "-d", "x", "http://x"]).err(), Some(ParameterError::BadUse));
    assert_eq!(parse(&["-F", "a=b", "-d", "x", "http://x"]).err(), Some(ParameterError::BadUse));
}

#[test]
fn next_starts_a_new_operation_and_needs_a_url_before_it() {
    let invocation = parse(&["http://a", "-H", "A: 1", "--next", "http://b"]).unwrap();
    assert_eq!(invocation.operations.len(), 2);
    assert!(invocation.operations[1].headers.is_empty());
    assert_eq!(parse(&["-v", "--next", "http://b"]).err(), Some(ParameterError::BadUse));
}

#[test]
fn versions_and_proxies_are_chosen_by_the_last_option() {
    let invocation = parse(&["--http1.1", "--http2", "--socks5-hostname", "localhost:9050", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].http, HTTPChoice::V2);
    assert_eq!(invocation.operations[0].proxy_kind, ProxyKind::SOCKS5Hostname);
}

#[test]
fn ntlm_and_negotiate_are_refused_as_not_built_in() {
    let error = parse(&["--ntlm", "http://x"]).err().unwrap();
    assert_eq!(error, ParameterError::Unsupported);
    assert_eq!(error.exit_code(), 4);
}

#[test]
fn help_and_version_are_requests_with_exit_zero() {
    assert_eq!(parse(&["--help", "all"]).err(), Some(ParameterError::HelpRequested(Some("all".into()))));
    assert_eq!(parse(&["-V"]).err().map(|error| error.exit_code()), Some(0));
}

#[test]
fn a_config_file_reads_options_with_and_without_dashes() {
    let mut invocation = Invocation::new();
    let text = "# comment\nurl = \"http://example.com/a b\"\n--header \"X-A: 1\"\nsilent\nuser-agent: \"x\\ty\"\n";
    ConfigFile::parse(text, "test", &mut invocation, 5).unwrap();
    let operation = &invocation.operations[0];
    assert_eq!(operation.targets[0].url.as_deref(), Some("http://example.com/a b"));
    assert_eq!(operation.headers, vec!["X-A: 1".to_string()]);
    assert_eq!(operation.user_agent.as_deref(), Some("x\ty"));
    assert!(invocation.global.silent);
}

#[test]
fn a_config_file_refuses_an_argument_to_an_option_without_one() {
    let mut invocation = Invocation::new();
    assert_eq!(ConfigFile::parse("silent yes\n", "test", &mut invocation, 5).err(), Some(ParameterError::GotExtraParameter));
}

#[test]
fn variables_expand_with_functions() {
    let invocation =
        parse(&["--variable", "name= a b ", "--expand-header", "X: {{name:trim:url}}", "--expand-user-agent", "{{name:trim:b64}}", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].headers, vec!["X: a%20b".to_string()]);
    assert_eq!(invocation.operations[0].user_agent.as_deref(), Some("YSBi"));
}

#[test]
fn an_escaped_brace_stays_literal_and_unset_variables_are_empty() {
    let invocation = parse(&["--expand-header", "X: \\{{a}} {{missing}}!", "http://x"]).unwrap();
    assert_eq!(invocation.operations[0].headers, vec!["X: {{a}} !".to_string()]);
}

#[test]
fn numbers_follow_curls_rules() {
    assert_eq!(Numbers::milliseconds("2.5"), Ok(2500));
    assert_eq!(Numbers::milliseconds("0.0001"), Ok(0));
    assert_eq!(Numbers::milliseconds("-1"), Err(ParameterError::BadNumeric));
    assert_eq!(Numbers::unsigned("-1"), Err(ParameterError::NegativeNumeric));
    assert_eq!(Numbers::size("1k"), Ok(1024));
    assert_eq!(Numbers::size("1.5M"), Ok(1572864));
    assert_eq!(Numbers::size("2.5"), Err(ParameterError::BadUse));
    assert_eq!(Numbers::size("3x"), Err(ParameterError::BadUse));
}

#[test]
fn max_redirs_accepts_minus_one_only() {
    assert_eq!(parse(&["--max-redirs", "-1", "http://x"]).unwrap().operations[0].max_redirects, -1);
    assert_eq!(parse(&["--max-redirs", "-2", "http://x"]).err(), Some(ParameterError::BadNumeric));
}

#[test]
fn every_option_kind_is_consistent_with_its_flags() {
    for spec in OptionSpec::ALL {
        if spec.negative {
            assert_eq!(spec.kind, ArgumentKind::Bool, "--{} is documented as --no-{} and so is a boolean", spec.name, spec.name);
        }
    }
}

#[test]
fn globs_expand_last_part_fastest() {
    let glob = URLGlob::parse("http://x/{a,b}/[1-2]").unwrap();
    let urls: Vec<String> = glob.combinations().map(|indices| glob.url(&indices)).collect();
    assert_eq!(urls, ["http://x/a/1", "http://x/a/2", "http://x/b/1", "http://x/b/2"]);
}

#[test]
fn ranges_pad_step_and_name() {
    let glob = URLGlob::parse("http://x/[001-010:5]/[a-e:2]").unwrap();
    let urls: Vec<String> = glob.combinations().map(|indices| glob.url(&indices)).collect();
    assert_eq!(urls, ["http://x/001/a", "http://x/001/c", "http://x/001/e", "http://x/006/a", "http://x/006/c", "http://x/006/e"]);
    let named = URLGlob::parse("http://x/{<animal>cat,dog}").unwrap();
    let indices: Vec<Vec<u64>> = named.combinations().collect();
    assert_eq!(named.file_name("#<animal>-#1.txt", &indices[1]).unwrap(), "dog-dog.txt");
}

#[test]
fn ipv6_literals_and_escapes_are_not_globs() {
    let glob = URLGlob::parse("http://[::1]:8080/\\{x\\}").unwrap();
    assert!(!glob.globbed());
    assert_eq!(glob.url(&vec![0; glob.parts.len()]), "http://[::1]:8080/{x}");
}

#[test]
fn malformed_globs_are_refused() {
    for pattern in ["http://x/{a", "http://x/[1-]", "http://x/{}", "http://x/[5-1]", "http://x/}"] {
        assert!(URLGlob::parse(pattern).is_err(), "{} is malformed", pattern);
    }
}
