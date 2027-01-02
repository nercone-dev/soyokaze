//! Server-sent events: HTML Living Standard §9.2.5 "Parsing an event stream"
//! and §9.2.6 "Interpreting an event stream".
//!
//! Every expectation is written from the algorithm's text. The examples
//! marked "HTML §9.2.6 example" are the standard's own; the rest are written
//! from the algorithm. Each stream is also fed one octet at a time, because
//! the parser must not depend on where the body is split.

use soyokaze::errors::Error;
use soyokaze::sse::{Event, EventLimits, EventStream};

fn event(event: &str, data: &str, id: &str) -> Event {
    Event { event: event.into(), data: data.into(), id: id.into() }
}

/// Feeds `chunks` in order, then ends the body, and returns every event.
fn feed(chunks: &[&[u8]], limits: EventLimits) -> Result<(Vec<Event>, EventStream), Error> {
    let mut stream = EventStream::new(limits);
    let mut events = Vec::new();

    for chunk in chunks {
        stream.push(chunk)?;
        while let Some(event) = stream.next_event()? {
            events.push(event);
        }
    }
    stream.finish();
    while let Some(event) = stream.next_event()? {
        events.push(event);
    }
    Ok((events, stream))
}

/// The events of `body`, fed whole and fed one octet at a time; both must agree.
fn parse(body: &[u8]) -> Vec<Event> {
    let (whole, _) = feed(&[body], EventLimits::default()).unwrap();
    let octets: Vec<&[u8]> = body.chunks(1).collect();
    let (split, _) = feed(&octets, EventLimits::default()).unwrap();

    assert_eq!(whole, split, "the events must not depend on how the body is split");
    whole
}

fn stream_of(body: &[u8]) -> EventStream {
    feed(&[body], EventLimits::default()).unwrap().1
}

// HTML §9.2.6 examples.

#[test]
fn the_stock_example_joins_data_lines_with_line_feeds() {
    assert_eq!(parse(b"data: YHOO\ndata: +2\ndata: 10\n\n"), [event("message", "YHOO\n+2\n10", "")]);
}

#[test]
fn the_id_example_sets_and_then_clears_the_last_event_id() {
    let body = b": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n";

    assert_eq!(
        parse(body),
        [event("message", "first event", "1"), event("message", "second event", ""), event("message", " third event", "")],
        "a comment block fires nothing; a bare `id` resets the ID; only one space after the colon is removed",
    );
}

#[test]
fn the_empty_data_example_fires_two_events_and_drops_the_last_block() {
    // "data" alone gives an empty data string plus LF; the middle block gives
    // "\n\n" minus its last LF; the last block has no blank line after it.
    assert_eq!(parse(b"data\n\ndata\ndata\n\ndata:"), [event("message", "", ""), event("message", "\n", "")]);
}

#[test]
fn a_space_after_the_colon_is_optional() {
    assert_eq!(parse(b"data:test\n\ndata: test\n\n"), [event("message", "test", ""), event("message", "test", "")]);
}

// Line endings (§9.2.5: CRLF, LF, or CR).

#[test]
fn crlf_lf_and_cr_each_end_a_line() {
    let expected = [event("message", "a\nb", "")];

    assert_eq!(parse(b"data: a\r\ndata: b\r\n\r\n"), expected);
    assert_eq!(parse(b"data: a\ndata: b\n\n"), expected);
    assert_eq!(parse(b"data: a\rdata: b\r\r"), expected);
    assert_eq!(parse(b"data: a\rdata: b\n\r\n"), expected);
}

#[test]
fn a_cr_ending_one_chunk_and_an_lf_starting_the_next_are_one_line_ending() {
    let (events, _) = feed(&[b"data: a\r", b"\ndata: b\r", b"\n\r", b"\n"], EventLimits::default()).unwrap();

    assert_eq!(events, [event("message", "a\nb", "")], "a split CRLF must not read as an extra blank line");
}

#[test]
fn lf_then_cr_is_two_line_endings() {
    assert_eq!(parse(b"data: a\n\r"), [event("message", "a", "")]);
}

#[test]
fn a_cr_at_the_very_end_of_the_body_ends_its_line() {
    // §9.2.5: a CR not followed by LF is a line ending, end of stream included.
    assert_eq!(parse(b"data: a\r\r"), [event("message", "a", "")]);
}

// Fields.

#[test]
fn a_comment_line_is_ignored() {
    assert_eq!(parse(b":data: no\ndata: yes\n: event: no\n\n"), [event("message", "yes", "")]);
}

#[test]
fn a_line_without_a_colon_is_a_field_with_an_empty_value() {
    assert_eq!(parse(b"data\ndata\ndata\n\n"), [event("message", "\n\n", "")]);
    assert_eq!(parse(b"event\ndata: x\n\n"), [event("message", "x", "")]);
}

#[test]
fn only_the_first_colon_separates_the_field() {
    assert_eq!(parse(b"data: a: b:c\n\n"), [event("message", "a: b:c", "")]);
}

#[test]
fn only_one_leading_space_is_removed_and_nothing_else_is_trimmed() {
    assert_eq!(parse(b"data:   a  \n\n"), [event("message", "  a  ", "")]);
    assert_eq!(parse(b"data:\ta\n\n"), [event("message", "\ta", "")]);
}

#[test]
fn field_names_are_case_sensitive_and_unknown_ones_are_ignored() {
    assert_eq!(parse(b"Data: a\nDATA: b\nfoo: c\ndata : d\n data: e\n\n"), []);
    assert_eq!(parse(b"foo: c\ndata: x\nbar\n\n"), [event("message", "x", "")]);
}

#[test]
fn the_event_field_sets_the_type_and_the_last_one_wins() {
    assert_eq!(parse(b"event: a\nevent: b\ndata: x\n\n"), [event("b", "x", "")]);
}

#[test]
fn an_empty_event_type_means_message() {
    assert_eq!(parse(b"event: a\nevent:\ndata: x\n\n"), [event("message", "x", "")]);
}

#[test]
fn the_event_type_is_reset_after_each_dispatch() {
    assert_eq!(parse(b"event: a\ndata: x\n\ndata: y\n\n"), [event("a", "x", ""), event("message", "y", "")]);
}

#[test]
fn a_blank_line_without_data_dispatches_nothing_and_resets_the_type() {
    // §9.2.6 dispatch step: an empty data buffer resets data and type.
    assert_eq!(parse(b"event: a\n\ndata: x\n\n"), [event("message", "x", "")]);
    assert_eq!(parse(b"\n\n\n"), []);
}

#[test]
fn only_one_trailing_line_feed_is_removed_from_the_data() {
    assert_eq!(parse(b"data: a\ndata:\ndata:\n\n"), [event("message", "a\n\n", "")]);
}

#[test]
fn the_last_event_id_persists_across_events() {
    assert_eq!(parse(b"id: 7\ndata: a\n\ndata: b\n\nid: 8\ndata: c\n\n"), [event("message", "a", "7"), event("message", "b", "7"), event("message", "c", "8")],);
}

#[test]
fn an_id_may_come_after_the_data_of_its_event() {
    assert_eq!(parse(b"data: a\nid: 1\n\n"), [event("message", "a", "1")]);
}

#[test]
fn an_id_containing_null_is_ignored() {
    assert_eq!(parse(b"id: 1\ndata: a\n\nid: 2\x003\ndata: b\n\n"), [event("message", "a", "1"), event("message", "b", "1")]);
}

#[test]
fn an_empty_id_clears_the_last_event_id() {
    assert_eq!(parse(b"id: 1\ndata: a\n\nid:\ndata: b\n\n"), [event("message", "a", "1"), event("message", "b", "")]);
}

#[test]
fn the_last_event_id_moves_on_a_blank_line_even_without_data() {
    // §9.2.6 dispatch step 1 runs before the empty-data check.
    let stream = stream_of(b"id: 5\n\n");

    assert_eq!(stream.last_event_id(), "5");
}

#[test]
fn an_id_without_its_blank_line_does_not_move_the_last_event_id() {
    let stream = stream_of(b"id: 1\ndata: a\n\nid: 2\ndata: b\n");

    assert_eq!(stream.last_event_id(), "1", "the second event never dispatched");
}

#[test]
fn a_retry_of_ascii_digits_sets_the_reconnection_time() {
    assert_eq!(stream_of(b"retry: 2500\n").retry(), Some(2500), "retry takes effect without a blank line");
    assert_eq!(stream_of(b"retry: 10\nretry: 0\n").retry(), Some(0));
}

#[test]
fn a_retry_that_is_not_only_ascii_digits_is_ignored() {
    for body in [
        &b"retry: 1000\nretry: 1.5\n"[..],
        b"retry: 1000\nretry: -1\n",
        b"retry: 1000\nretry: 20 \n",
        b"retry: 1000\nretry: +3\n",
        b"retry: 1000\nretry: \xD9\xA3\n",
        b"retry: 1000\nretry:\n",
    ] {
        assert_eq!(stream_of(body).retry(), Some(1000), "{:?}", String::from_utf8_lossy(body));
    }
    assert_eq!(stream_of(b"retry: x\n").retry(), None);
}

#[test]
fn retry_does_not_dispatch_or_touch_the_event() {
    assert_eq!(parse(b"retry: 5\n\ndata: a\nretry: 6\n\n"), [event("message", "a", "")]);
}

// End of stream.

#[test]
fn an_event_without_its_blank_line_is_not_dispatched_at_the_end() {
    assert_eq!(parse(b"data: a\n\ndata: b\n"), [event("message", "a", "")]);
    assert_eq!(parse(b"data: a\n\ndata: b"), [event("message", "a", "")]);
}

#[test]
fn complete_lines_pushed_before_finish_are_still_read() {
    let mut stream = EventStream::new(EventLimits::default());
    stream.push(b"data: a\n\ndata: b\n\ndata: c").unwrap();
    stream.finish();

    assert_eq!(stream.next_event().unwrap(), Some(event("message", "a", "")));
    assert_eq!(stream.next_event().unwrap(), Some(event("message", "b", "")));
    assert_eq!(stream.next_event().unwrap(), None);
    assert_eq!(stream.next_event().unwrap(), None);
}

#[test]
fn pushing_after_finish_is_refused() {
    let mut stream = EventStream::new(EventLimits::default());
    stream.finish();

    assert!(matches!(stream.push(b"data: a\n\n"), Err(Error::Invalid(_))));
}

#[test]
fn an_event_waits_for_its_blank_line() {
    let mut stream = EventStream::new(EventLimits::default());
    stream.push(b"data: a\n").unwrap();
    assert_eq!(stream.next_event().unwrap(), None);
    stream.push(b"\n").unwrap();
    assert_eq!(stream.next_event().unwrap(), Some(event("message", "a", "")));
}

// Decoding (§9.2.5: UTF-8 decode).

#[test]
fn a_leading_bom_is_skipped() {
    assert_eq!(parse(b"\xEF\xBB\xBFdata: a\n\n"), [event("message", "a", "")]);
}

#[test]
fn a_bom_split_across_chunks_is_skipped() {
    let (events, _) = feed(&[b"\xEF", b"\xBB", b"\xBFdata: a\n\n"], EventLimits::default()).unwrap();

    assert_eq!(events, [event("message", "a", "")]);
}

#[test]
fn only_one_leading_bom_is_skipped() {
    // The second BOM is part of the first field name, so the line is an
    // unknown field and is ignored.
    assert_eq!(parse(b"\xEF\xBB\xBF\xEF\xBB\xBFdata: a\n\n"), []);
}

#[test]
fn a_bom_after_the_start_is_not_skipped() {
    assert_eq!(parse(b"data: a\n\n\xEF\xBB\xBFdata: b\n\ndata: \xEF\xBB\xBFc\n\n"), [event("message", "a", ""), event("message", "\u{FEFF}c", "")]);
}

#[test]
fn a_bom_at_the_start_is_skipped_even_before_a_blank_line() {
    assert_eq!(parse(b"\xEF\xBB\xBF\ndata: a\n\n"), [event("message", "a", "")]);
}

#[test]
fn multibyte_characters_split_across_chunks_decode_whole() {
    let body = "event: 天気\ndata: 晴れ ☀ 😀\n\n".as_bytes();
    let expected = [event("天気", "晴れ ☀ 😀", "")];

    assert_eq!(parse(body), expected);
    for split in 1..body.len() {
        let (events, _) = feed(&[&body[..split], &body[split..]], EventLimits::default()).unwrap();
        assert_eq!(events, expected, "split at {split}");
    }
}

#[test]
fn invalid_utf8_is_replaced_with_u_fffd() {
    // Encoding §4.1 UTF-8 decoder: one U+FFFD per maximal invalid subpart.
    assert_eq!(parse(b"data: a\xFFb\n\n"), [event("message", "a\u{FFFD}b", "")]);
    assert_eq!(parse(b"data: \xE6\x97\n\n"), [event("message", "\u{FFFD}", "")], "a truncated sequence before the line ending");
    assert_eq!(parse(b"data: \xC0\x80\n\n"), [event("message", "\u{FFFD}\u{FFFD}", "")], "an overlong form");
    assert_eq!(parse(b"data: \xED\xA0\x80\n\n"), [event("message", "\u{FFFD}\u{FFFD}\u{FFFD}", "")], "a surrogate");
}

#[test]
fn a_bad_octet_in_a_field_name_makes_it_unknown() {
    assert_eq!(parse(b"dat\xE1: a\ndata: b\n\n"), [event("message", "b", "")]);
}

// Limits.

#[test]
fn the_default_limits_are_the_documented_ones() {
    assert_eq!(EventLimits::default(), EventLimits { max_line: EventLimits::MAX_LINE, max_event: EventLimits::MAX_EVENT });
    assert_eq!(EventLimits::MAX_LINE, 64 * 1024);
    assert_eq!(EventLimits::MAX_EVENT, 1024 * 1024);
}

#[test]
fn a_line_at_the_ceiling_is_accepted_and_one_past_it_is_a_limit_error() {
    let limits = EventLimits { max_line: 10, max_event: 100 };

    let (events, _) = feed(&[b"data: 1234\n\n"], limits).unwrap();
    assert_eq!(events, [event("message", "1234", "")]);
    assert!(matches!(feed(&[b"data: 12345\n\n"], limits), Err(Error::Limit(_))));
}

#[test]
fn an_unterminated_line_past_the_ceiling_is_a_limit_error_without_waiting_for_its_end() {
    let limits = EventLimits { max_line: 10, max_event: 100 };
    let mut stream = EventStream::new(limits);

    stream.push(b"data: 1234").unwrap();
    assert_eq!(stream.next_event().unwrap(), None);
    stream.push(b"5").unwrap();
    assert!(matches!(stream.next_event(), Err(Error::Limit(_))));
}

#[test]
fn data_past_the_event_ceiling_is_a_limit_error() {
    let limits = EventLimits { max_line: 100, max_event: 8 };

    // "abc\n" + "def\n" is 8 octets: at the ceiling.
    let (events, _) = feed(&[b"data: abc\ndata: def\n\n"], limits).unwrap();
    assert_eq!(events, [event("message", "abc\ndef", "")]);
    assert!(matches!(feed(&[b"data: abc\ndata: defg\n\n"], limits), Err(Error::Limit(_))));
}

#[test]
fn the_event_ceiling_counts_each_event_on_its_own() {
    let limits = EventLimits { max_line: 100, max_event: 4 };
    let (events, _) = feed(&[b"data: abc\n\ndata: def\n\ndata: ghi\n\n"], limits).unwrap();

    assert_eq!(events.len(), 3);
}

#[test]
fn an_error_ends_the_stream() {
    let limits = EventLimits { max_line: 10, max_event: 100 };
    let mut stream = EventStream::new(limits);

    stream.push(b"id: 1\ndata: a\n\ndata: this line is too long\n\ndata: b\n\n").unwrap();
    assert_eq!(stream.next_event().unwrap(), Some(event("message", "a", "1")));
    assert!(matches!(stream.next_event(), Err(Error::Limit(_))));
    assert_eq!(stream.next_event().unwrap(), None);
    assert!(matches!(stream.push(b"data: c\n\n"), Err(Error::Invalid(_))));
    assert_eq!(stream.last_event_id(), "1");
}

#[test]
fn a_flood_of_small_events_does_not_queue_them() {
    // Each event is read only when asked for, so a chunk of many events
    // holds one at a time, not a copy of the ID for each.
    let mut body = format!("id: {}\n", "x".repeat(1000)).into_bytes();
    for _ in 0..10_000 {
        body.extend_from_slice(b"data\n\n");
    }
    let mut stream = EventStream::new(EventLimits::default());
    stream.push(&body).unwrap();

    let mut count = 0;
    while let Some(event) = stream.next_event().unwrap() {
        assert_eq!(event.data, "");
        assert_eq!(event.id.len(), 1000);
        count += 1;
    }
    assert_eq!(count, 10_000);
}

// Robustness.

#[test]
fn arbitrary_octets_never_panic_and_splitting_never_changes_the_result() {
    // A small xorshift generator over an alphabet weighted toward the octets
    // the parser treats specially.
    let alphabet: &[u8] = b"\r\n\r\n:: datidevntry0123456789\xEF\xBB\xBF\xFF\xC3\xA9\x00";
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for _ in 0..2000 {
        let length = (next() % 200) as usize;
        let body: Vec<u8> = (0..length).map(|_| alphabet[(next() % alphabet.len() as u64) as usize]).collect();
        let limits = EventLimits { max_line: 40, max_event: 60 };

        let whole = feed(&[&body], limits);
        let split_at = if body.is_empty() { 0 } else { (next() as usize) % body.len() };
        let split = feed(&[&body[..split_at], &body[split_at..]], limits);

        match (whole, split) {
            (Ok((a, _)), Ok((b, _))) => assert_eq!(a, b, "{body:?} split at {split_at}"),
            (Err(Error::Limit(_)), Err(Error::Limit(_))) => {}
            (a, b) => panic!("{body:?} split at {split_at}: {:?} vs {:?}", a.map(|r| r.0), b.map(|r| r.0)),
        }
    }
}

#[test]
fn the_media_type_is_text_event_stream() {
    assert_eq!(EventStream::MEDIA_TYPE, "text/event-stream");
}

// HTML §9.2.5: the stream is a sequence of lines however it is split; a line
// near EventLimits::max_line arriving one octet at a time is still one line.
#[test]
fn a_long_line_arriving_an_octet_at_a_time_is_one_line() {
    let mut body = b"data: ".to_vec();
    body.extend(std::iter::repeat_n(b'x', EventLimits::MAX_LINE - 16));
    body.extend_from_slice(b"\n\n");

    let octets: Vec<&[u8]> = body.chunks(1).collect();
    let (events, _) = feed(&octets, EventLimits::default()).expect("the stream was refused");
    assert_eq!(events, vec![event("message", &"x".repeat(EventLimits::MAX_LINE - 16), "")]);
}

// HTML §9.2.6: the last event ID stays until an `id` field changes it, and
// every blank line dispatches with it. A stream that sets a long one and then
// sends only blank lines, one octet each, must not cost a copy of it per
// octet; and a changed or emptied ID still takes effect at the next dispatch.
#[test]
fn blank_lines_do_not_cost_a_copy_of_the_last_event_id_each() {
    let id = "x".repeat(EventLimits::MAX_LINE - 16);
    let mut stream = EventStream::new(EventLimits::default());
    stream.push(format!("id: {id}\n\n").as_bytes()).expect("the push was refused");
    stream.push(&vec![b'\n'; 4 << 20]).expect("the push was refused");

    let started = std::time::Instant::now();
    assert_eq!(stream.next_event().expect("the stream was refused"), None);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(stream.last_event_id(), id);

    stream.push(b"data: a\n\nid: 2\ndata: b\n\nid\n\ndata: c\n\n").expect("the push was refused");
    for (data, id) in [("a", id.as_str()), ("b", "2"), ("c", "")] {
        assert_eq!(stream.next_event().expect("the stream was refused"), Some(event("message", data, id)));
    }
}

/// Events under one ID share it. Copied into each, a long ID set once would
/// let a peer spend thousands of octets here for each few it sends.
#[test]
fn events_under_one_id_share_it() {
    let id = "x".repeat(60_000);
    let mut stream = EventStream::new(EventLimits::default());
    stream.push(format!("id: {id}\ndata\n\ndata\n\nid: {id}y\ndata\n\n").as_bytes()).unwrap();

    let [first, second, third] = std::array::from_fn(|_| stream.next_event().unwrap().expect("an event"));
    assert_eq!((first.id.as_str(), second.id.as_str()), (id.as_str(), id.as_str()));
    assert!(std::ptr::eq(first.id.as_str(), second.id.as_str()), "the ID was copied");
    assert!(std::ptr::eq(second.id.as_str(), first.id.clone().as_str()));
    assert_eq!(third.id.len(), id.len() + 1, "an event keeps the ID it was dispatched under");
    assert_eq!(stream.last_event_id(), third.id.as_str());
}
