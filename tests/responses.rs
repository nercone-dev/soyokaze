//! The ready-made responses, checked against the media types and status codes
//! the specifications give them.

use soyokaze::types::{Body, Method, Request, Version};
use soyokaze::{FileResponse, HTMLResponse, JSONResponse, MarkdownResponse, Message, PlainTextResponse, RedirectResponse, Response, Status, TextResponse};

#[test]
fn each_response_carries_its_media_type_and_a_200() {
    let expected = [
        // RFC 2046 §4.1.2 leaves text/plain US-ASCII without a charset, so
        // text held as a Rust string is labelled UTF-8.
        (PlainTextResponse::new("hi"), "text/plain; charset=utf-8"),
        (HTMLResponse::new("<p>"), "text/html; charset=utf-8"),
        // RFC 7763 §2: charset is required on text/markdown.
        (MarkdownResponse::new("# hi"), "text/markdown; charset=utf-8"),
        // RFC 8259 §11: application/json has no charset parameter.
        (JSONResponse::new("{}"), "application/json"),
        // RFC 4180 §3 registers text/csv with an optional charset.
        (TextResponse::new("text/csv; charset=utf-8", "a,b\n"), "text/csv; charset=utf-8"),
    ];

    for (response, content_type) in expected {
        assert_eq!(response.status_code, 200);
        assert_eq!(response.headers.get_all("content-type").collect::<Vec<_>>(), [content_type]);
        assert!(matches!(response.body, Some(Body::Text(_))));
    }
}

#[test]
fn a_file_response_names_the_file_and_types_it_by_extension() {
    let response = FileResponse::new("/srv/app.js");

    assert_eq!(response.status_code, 200);
    assert_eq!(response.headers.get("content-type"), Some("text/javascript"));
    assert_eq!(response.body, Some(Body::File("/srv/app.js".to_owned())));
}

#[test]
fn content_types_come_from_the_extension() {
    assert_eq!(FileResponse::content_type("/index.html"), "text/html");
    assert_eq!(FileResponse::content_type("/style.CSS"), "text/css");
    assert_eq!(FileResponse::content_type("/pkg/app.wasm"), "application/wasm");
    assert_eq!(FileResponse::content_type("/photo.jpeg"), "image/jpeg");
    assert_eq!(FileResponse::content_type("/README"), "application/octet-stream");
    assert_eq!(FileResponse::content_type("/v1.0/README"), "application/octet-stream");
    assert_eq!(FileResponse::content_type(""), "application/octet-stream");
}

#[test]
fn a_redirect_keeps_the_method_and_names_its_target() {
    // RFC 9110 §15.4.8: 307 does not allow the method to change.
    let redirect = RedirectResponse::new("/elsewhere");

    assert_eq!(redirect.status_code, 307);
    assert_eq!(redirect.headers.get("location"), Some("/elsewhere"));
    assert!(redirect.body.is_none());

    let permanent = RedirectResponse::new("/elsewhere").with_status_code(308);
    assert_eq!(permanent.status_code, 308);
    assert_eq!(permanent.headers.get("location"), Some("/elsewhere"));
}

#[test]
fn a_ready_made_response_can_be_adjusted() {
    let response = PlainTextResponse::new("gone").with_status_code(410).with_header("cache-control", "no-store");

    assert_eq!(response.status_code, 410);
    assert_eq!(response.headers.get("cache-control"), Some("no-store"));
    assert_eq!(response.headers.get("content-type"), Some(PlainTextResponse::CONTENT_TYPE));
}

#[test]
fn a_response_crosses_into_a_message_as_a_response() {
    let message = Message::from(HTMLResponse::new("<p>"));

    assert_eq!(message.status_code, Some(200));
    assert_eq!(message.version, Version::V1_1);
    assert!(message.is_response());
    assert_eq!(Response::try_from(message).expect("it is a response").headers.get("content-type"), Some(HTMLResponse::CONTENT_TYPE));
}

#[test]
fn reason_phrases_follow_rfc_9110() {
    // RFC 9110 §15.
    assert_eq!(Status::reason(200), "OK");
    assert_eq!(Status::reason(404), "Not Found");
    assert_eq!(Status::reason(413), "Content Too Large");
    assert_eq!(Status::reason(422), "Unprocessable Content");
    assert_eq!(Status::reason(599), "Unknown");
}

mod ranges {
    //! `ByteRange`, against RFC 9110 §14.1.2.

    use soyokaze::ByteRange;

    #[test]
    fn the_forms_of_a_byte_range_resolve_against_the_length() {
        let cases = [
            // first-pos "-" last-pos, inclusive.
            ("bytes=0-499", ByteRange::Satisfiable(0, 499)),
            ("bytes=500-999", ByteRange::Satisfiable(500, 999)),
            // A last-pos past the end is the end.
            ("bytes=9500-20000", ByteRange::Satisfiable(9500, 9999)),
            // first-pos "-": to the end.
            ("bytes=9500-", ByteRange::Satisfiable(9500, 9999)),
            // "-" suffix-length: the last N octets, or all of them.
            ("bytes=-500", ByteRange::Satisfiable(9500, 9999)),
            ("bytes=-20000", ByteRange::Satisfiable(0, 9999)),
            // The unit is case-insensitive (§14.1).
            ("Bytes=0-0", ByteRange::Satisfiable(0, 0)),
            // Starting at or past the end, or a zero suffix, satisfies nothing.
            ("bytes=10000-", ByteRange::Unsatisfiable),
            ("bytes=10000-10001", ByteRange::Unsatisfiable),
            ("bytes=-0", ByteRange::Unsatisfiable),
            // Malformed or unsupported: ignored, and the whole sent (§14.2).
            ("bytes=5-1", ByteRange::Ignored),
            ("bytes=a-b", ByteRange::Ignored),
            ("bytes=-", ByteRange::Ignored),
            ("bytes", ByteRange::Ignored),
            ("items=0-1", ByteRange::Ignored),
            ("bytes=0-1,4-5", ByteRange::Ignored),
        ];

        for (value, expected) in cases {
            assert_eq!(ByteRange::parse(value, 10_000), expected, "{value}");
        }
    }

    /// §14.1.1: "When a selected representation has zero length, the only
    /// satisfiable form of range-spec in a GET request is a suffix-range
    /// with a non-zero suffix-length." A first-pos, and a zero suffix, ask
    /// for octets an empty representation does not have.
    #[test]
    fn of_an_empty_representation_only_a_non_zero_suffix_is_satisfiable() {
        assert_eq!(ByteRange::parse("bytes=0-", 0), ByteRange::Unsatisfiable);
        assert_eq!(ByteRange::parse("bytes=0-0", 0), ByteRange::Unsatisfiable);
        assert_eq!(ByteRange::parse("bytes=-0", 0), ByteRange::Unsatisfiable);
        assert_ne!(ByteRange::parse("bytes=-5", 0), ByteRange::Unsatisfiable, "a non-zero suffix is satisfiable");
    }
}

mod validators {
    //! `EntityTag`, against RFC 9110 §8.8.3 and §13.1.

    use soyokaze::EntityTag;

    #[test]
    fn the_comparison_functions_follow_the_table_in_8_8_3_2() {
        // RFC 9110 §8.8.3.2, the four example pairs.
        let pairs = [
            (r#"W/"1""#, r#"W/"1""#, false, true),
            (r#"W/"1""#, r#"W/"2""#, false, false),
            (r#"W/"1""#, r#""1""#, false, true),
            (r#""1""#, r#""1""#, true, true),
        ];

        for (left, right, strong, weak) in pairs {
            assert_eq!(EntityTag::matches([left].into_iter(), Some(right), true), strong, "strong {left} {right}");
            assert_eq!(EntityTag::matches([left].into_iter(), Some(right), false), weak, "weak {left} {right}");
        }
    }

    #[test]
    fn a_list_and_a_wildcard_are_read() {
        assert!(EntityTag::matches([r#""a", "b""#].into_iter(), Some(r#""b""#), true));
        assert!(EntityTag::matches([r#""a""#, r#""b""#].into_iter(), Some(r#""b""#), true), "a repeated field is one list");
        assert!(EntityTag::matches(["*"].into_iter(), Some(r#""b""#), true));
        assert!(EntityTag::matches(["*"].into_iter(), None, false), "* matches any current representation");
        assert!(!EntityTag::matches([r#""a""#].into_iter(), None, false));
        // A list that does not parse matches nothing.
        assert!(!EntityTag::matches(["b"].into_iter(), Some(r#""b""#), false));
        assert!(!EntityTag::matches([r#""a b""#].into_iter(), Some(r#""a b""#), false), "SP is not an etagc");
        assert_eq!(EntityTag::list(r#""a", W/"b",, "c""#), Some(vec![r#""a""#, r#"W/"b""#, r#""c""#]));
    }

    #[test]
    fn an_if_range_date_is_a_validator_only_when_strong() {
        // §13.1.5: a date must exactly match Last-Modified, and is only used
        // when Last-Modified is at least a second older than now.
        let modified = 784_111_777;
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert!(EntityTag::still(date, None, Some(modified), modified + 10));
        assert!(!EntityTag::still(date, None, Some(modified), modified), "a date within the same second is weak");
        assert!(!EntityTag::still("Sun, 06 Nov 1994 08:49:38 GMT", None, Some(modified), modified + 10));
        assert!(!EntityTag::still(r#"W/"x""#, Some(r#"W/"x""#), Some(modified), modified + 10), "a weak tag never validates a range");
        assert!(EntityTag::still(r#""x""#, Some(r#""x""#), None, 0));
    }
}

mod dates {
    //! `HTTPDate`, against RFC 9110 §5.6.7.

    use soyokaze::codecs::date::HTTPDate;

    /// 2026-12-02, which a two-digit year is judged against.
    const NOW: u64 = 1_796_169_600;

    #[test]
    fn all_three_formats_name_the_same_instant() {
        // The section's own example, in each of its three forms.
        let instant = Some(784_111_777);
        assert_eq!(HTTPDate::parse("Sun, 06 Nov 1994 08:49:37 GMT", NOW), instant);
        assert_eq!(HTTPDate::parse("Sunday, 06-Nov-94 08:49:37 GMT", NOW), instant);
        assert_eq!(HTTPDate::parse("Sun Nov  6 08:49:37 1994", NOW), instant);
    }

    #[test]
    fn a_two_digit_year_is_never_more_than_fifty_years_ahead() {
        // §5.6.7: a year more than 50 years in the future is the most recent
        // past year with the same last two digits.
        let near = HTTPDate::parse("Monday, 01-Jan-46 00:00:00 GMT", NOW).expect("did not parse");
        let far = HTTPDate::parse("Saturday, 01-Jan-94 00:00:00 GMT", NOW).expect("did not parse");
        assert_eq!(HTTPDate::year_of(near), 2046);
        assert_eq!(HTTPDate::year_of(far), 1994);
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "",
            "Sun, 06 Nov 1994 08:49:37",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:60 GMT",
            "Sun, 29 Feb 1900 00:00:00 GMT",
            "Mon, 01 Jan 1969 00:00:00 GMT",
            "Sun,  06 Nov 1994 08:49:37 GMT",
            "Sun Nov 6 08:49:37 1994",
        ] {
            assert_eq!(HTTPDate::parse(text, NOW), None, "{text:?}");
        }
        assert_eq!(HTTPDate::parse("Tue, 29 Feb 2000 00:00:00 GMT", NOW), Some(951_782_400), "2000 is a leap year");
    }
}

/// RFC 9110 §8.3: Content-Type names the media type of the content, and a 412
/// (§15.5.13) or 416 (§15.5.17) served for a file carries none of the file's
/// content, so it must not claim the file's type. §15.5.17: a 416 to a
/// byte-range request SHOULD carry `Content-Range: bytes */length`.
#[tokio::test]
async fn a_refused_file_request_does_not_claim_the_file_type() {
    let path = std::env::temp_dir().join(format!("soyokaze-responses-{}.png", std::process::id()));
    std::fs::write(&path, b"0123456789").expect("the fixture is written");
    let path = path.to_string_lossy().into_owned();

    let failed = FileResponse::serve(&Request::new(Method::GET, "/f.png").with_header("if-match", "\"other\""), path.clone()).await;
    assert_eq!(failed.status_code, 412);
    assert_eq!(failed.headers.get("content-type"), None);
    assert!(failed.body.is_none());

    let unsatisfiable = FileResponse::serve(&Request::new(Method::GET, "/f.png").with_header("range", "bytes=20-"), path.clone()).await;
    assert_eq!(unsatisfiable.status_code, 416);
    assert_eq!(unsatisfiable.headers.get("content-type"), None);
    assert_eq!(unsatisfiable.headers.get("content-range"), Some("bytes */10"));
    assert!(unsatisfiable.body.is_none());

    let whole = FileResponse::serve(&Request::new(Method::GET, "/f.png"), path.clone()).await;
    assert_eq!(whole.status_code, 200);
    assert_eq!(whole.headers.get("content-type"), Some("image/png"), "§8.3: content that is sent is labelled");

    let _ = std::fs::remove_file(&path);
}

/// RFC 9110 §8.8.2.1: "An origin server with a clock MUST NOT generate a
/// Last-Modified date that is later than the server's time of message
/// origination", and one taken from metadata that lies in the future "MUST"
/// be replaced with that date.
#[tokio::test]
async fn a_file_modified_in_the_future_is_not_dated_after_now() {
    let path = std::env::temp_dir().join(format!("soyokaze-future-{}.txt", std::process::id()));
    std::fs::write(&path, b"from the future").expect("the fixture is written");
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(10 * 365 * 24 * 60 * 60);
    std::fs::File::options().write(true).open(&path).and_then(|file| file.set_modified(future)).expect("the fixture is dated");

    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is before the epoch").as_secs();
    let response = FileResponse::serve(&Request::new(Method::GET, "/f.txt"), path.to_string_lossy().into_owned()).await;
    let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is before the epoch").as_secs();

    let last_modified = response.headers.get("last-modified").expect("Last-Modified is sent");
    let dated = soyokaze::codecs::date::HTTPDate::parse(last_modified, after).expect("Last-Modified is an HTTP-date");
    assert!((before..=after).contains(&dated), "Last-Modified {last_modified} is not the time of origination");

    let _ = std::fs::remove_file(&path);
}

/// A file in the temporary directory holding `content`, named for the test
/// and the process so that tests running at once do not share one.
fn fixture(name: &str, content: &[u8]) -> String {
    let path = std::env::temp_dir().join(format!("soyokaze-{name}-{}", std::process::id()));
    std::fs::write(&path, content).expect("the fixture is written");
    path.to_string_lossy().into_owned()
}

/// RFC 9110 §14.1.1: a non-zero suffix-range is satisfiable on an empty
/// representation, so it must not be answered 416 (§15.5.17); there are no
/// octets for a 206 to carry and no Content-Range form for zero of them
/// (§14.4), and a server may always answer with the whole representation
/// (§14.2), which here is empty.
#[tokio::test]
async fn a_suffix_range_of_an_empty_file_is_answered_with_the_empty_file() {
    let path = fixture("empty.txt", b"");

    let response = FileResponse::serve(&Request::new(Method::GET, "/e.txt").with_header("range", "bytes=-5"), path.clone()).await;
    assert_eq!(response.status_code, 200);
    assert_eq!(response.headers.get("content-range"), None);
    match response.body {
        Some(Body::Stream(stream)) => assert_eq!(stream.collect().await.expect("the body is read").len(), 0),
        other => panic!("the empty file is not sent: {other:?}"),
    }

    let first = FileResponse::serve(&Request::new(Method::GET, "/e.txt").with_header("range", "bytes=0-"), path.clone()).await;
    assert_eq!(first.status_code, 416, "§14.1.1: a first-pos at or past the length is unsatisfiable");
    assert_eq!(first.headers.get("content-range"), Some("bytes */0"));

    let _ = std::fs::remove_file(&path);
}

/// RFC 9110 §14.6: the parts of a multipart/byteranges response SHOULD come
/// in the order the request named the ranges.
#[tokio::test]
async fn the_parts_of_a_file_follow_the_order_of_the_ranges() {
    let content: Vec<u8> = (0..1000u32).map(|index| b'a' + (index % 26) as u8).collect();
    let path = fixture("order.txt", &content);

    let response = FileResponse::serve(&Request::new(Method::GET, "/o.txt").with_header("range", "bytes=900-901,0-1"), path.clone()).await;
    assert_eq!(response.status_code, 206);
    let Some(Body::Stream(stream)) = response.body else { panic!("no multipart body") };
    let body = stream.collect().await.expect("the body is read");
    let text = String::from_utf8_lossy(&body);
    let late = text.find("content-range: bytes 900-901/1000").expect("the part for 900-901 is missing");
    let early = text.find("content-range: bytes 0-1/1000").expect("the part for 0-1 is missing");
    assert!(late < early, "the part asked for first must come first: {text}");

    let _ = std::fs::remove_file(&path);
}

/// RFC 9110 §13.1.3: "A recipient MUST ignore the If-Modified-Since header
/// field if ... the field value has more than one member"; §13.1.4 the same
/// of If-Unmodified-Since. Each of the two field lines alone would decide the
/// answer (304, or 412); sent together they are one field of two members,
/// which must be ignored and the file sent.
#[tokio::test]
async fn a_date_condition_with_more_than_one_member_is_ignored() {
    let path = fixture("dates.txt", b"0123456789");
    let later = "Fri, 31 Dec 9999 23:59:59 GMT";
    let earlier = "Thu, 01 Jan 1970 00:00:00 GMT";

    let alone = FileResponse::serve(&Request::new(Method::GET, "/d.txt").with_header("if-modified-since", later), path.clone()).await;
    assert_eq!(alone.status_code, 304, "the fixture: one line alone is a condition");
    let twice =
        FileResponse::serve(&Request::new(Method::GET, "/d.txt").with_header("if-modified-since", later).with_header("if-modified-since", later), path.clone())
            .await;
    assert_eq!(twice.status_code, 200, "If-Modified-Since on two lines must be ignored");

    let alone = FileResponse::serve(&Request::new(Method::GET, "/d.txt").with_header("if-unmodified-since", earlier), path.clone()).await;
    assert_eq!(alone.status_code, 412, "the fixture: one line alone is a condition");
    let twice = FileResponse::serve(
        &Request::new(Method::GET, "/d.txt").with_header("if-unmodified-since", earlier).with_header("if-unmodified-since", earlier),
        path.clone(),
    )
    .await;
    assert_eq!(twice.status_code, 200, "If-Unmodified-Since on two lines must be ignored");

    // §13.1.4: "including when the field value appears to be a list of dates".
    let listed =
        FileResponse::serve(&Request::new(Method::GET, "/d.txt").with_header("if-unmodified-since", format!("{earlier}, {earlier}")), path.clone()).await;
    assert_eq!(listed.status_code, 200, "a list of dates on one line must be ignored");

    let _ = std::fs::remove_file(&path);
}

/// RFC 9110 §13.1.5: If-Range is one entity-tag or one HTTP-date. A field of
/// two members names no single validator, so the condition cannot be true,
/// and "A recipient of an If-Range header field MUST ignore the Range header
/// field if the If-Range condition evaluates to false."
#[tokio::test]
async fn an_if_range_of_more_than_one_member_sends_the_whole_file() {
    let path = fixture("ifrange.txt", b"0123456789");

    let whole = FileResponse::serve(&Request::new(Method::GET, "/i.txt"), path.clone()).await;
    let tag = whole.headers.get("etag").expect("an ETag is sent").to_owned();

    let alone =
        FileResponse::serve(&Request::new(Method::GET, "/i.txt").with_header("range", "bytes=0-1").with_header("if-range", tag.clone()), path.clone()).await;
    assert_eq!(alone.status_code, 206, "the fixture: a matching If-Range lets the range through");

    let twice = FileResponse::serve(
        &Request::new(Method::GET, "/i.txt").with_header("range", "bytes=0-1").with_header("if-range", tag.clone()).with_header("if-range", tag),
        path.clone(),
    )
    .await;
    assert_eq!(twice.status_code, 200);
    assert_eq!(twice.headers.get("content-range"), None);

    let _ = std::fs::remove_file(&path);
}

/// A FIFO is not a file with content to send: FileResponse::serve answers
/// 404, and must do so at once rather than wait for a writer to open the
/// other end, which a plain open of a FIFO does.
#[tokio::test]
async fn a_fifo_is_refused_without_waiting_for_a_writer() {
    let path = std::env::temp_dir().join(format!("soyokaze-fifo-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let status = std::process::Command::new("mkfifo").arg(&path).status().expect("mkfifo did not run");
    assert!(status.success(), "the FIFO is made");
    let path = path.to_string_lossy().into_owned();

    let served = tokio::time::timeout(std::time::Duration::from_secs(5), FileResponse::serve(&Request::new(Method::GET, "/p"), path.clone())).await;
    assert_eq!(served.expect("serving a FIFO waited for a writer").status_code, 404);

    let opened = tokio::time::timeout(std::time::Duration::from_secs(5), soyokaze::types::BodyStream::file(&path)).await;
    let Err(error) = opened.expect("opening a FIFO waited for a writer") else { panic!("a FIFO is not a regular file") };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    let _ = std::fs::remove_file(&path);
}
