"""Server-sent events, verified against the HTML Living Standard §9.2.5
"Parsing an event stream" and §9.2.6 "Interpreting an event stream", with its
own examples."""

from typing import List, Sequence, Union

import pytest

from soyokaze.errors import InvalidError, LimitError
from soyokaze.sse import Event, EventLimits, EventStream

def events(chunks: Sequence[Union[str, bytes]], limits: EventLimits = EventLimits()) -> List[Event]:
    stream = EventStream(limits)
    read: List[Event] = []
    for chunk in chunks:
        stream.push(chunk)
        while (event := stream.next_event()) is not None:
            read.append(event)
    stream.finish()
    while (event := stream.next_event()) is not None:
        read.append(event)
    return read

def every_split(body: bytes) -> List[Event]:
    """The events of ``body``, which must be the same however it is split."""
    whole = events([body])
    for at in range(len(body) + 1):
        assert events([body[:at], body[at:]]) == whole, at
    return whole

def test_the_media_type_is_text_event_stream() -> None:
    assert EventStream.MEDIA_TYPE == "text/event-stream"

def test_the_stock_example_joins_data_lines_with_line_feeds() -> None:
    assert every_split(b"data: YHOO\ndata: +2\ndata: 10\n\n") == [Event("message", "YHOO\n+2\n10", "")]

def test_the_id_example_sets_and_then_clears_the_last_event_id() -> None:
    body = b": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n"
    assert every_split(body) == [Event("message", "first event", "1"), Event("message", "second event", ""), Event("message", " third event", "")]

def test_the_empty_data_example_fires_two_events_and_drops_the_last_block() -> None:
    assert every_split(b"data\n\ndata\ndata\n\ndata:") == [Event("message", "", ""), Event("message", "\n", "")]

def test_the_two_events_example_reads_the_same_with_or_without_the_space() -> None:
    assert every_split(b"data:test\n\ndata: test\n\n") == [Event("message", "test", ""), Event("message", "test", "")]

def test_crlf_lf_and_cr_each_end_a_line() -> None:
    expected = [Event("message", "a\nb", "")]
    for body in (b"data: a\r\ndata: b\r\n\r\n", b"data: a\ndata: b\n\n", b"data: a\rdata: b\r\r"):
        assert every_split(body) == expected

def test_the_event_field_names_the_type_and_resets_after_dispatch() -> None:
    assert every_split(b"event: add\ndata: 73857293\n\ndata: x\n\n") == [Event("add", "73857293", ""), Event("message", "x", "")]

def test_a_leading_byte_order_mark_is_skipped() -> None:
    # §9.2.5: UTF-8 decode drops one leading BOM.
    assert every_split(b"\xef\xbb\xbfdata: a\n\n") == [Event("message", "a", "")]

def test_retry_takes_only_digits() -> None:
    stream = EventStream()
    stream.push(b"retry: 1500\n\nretry: 15x\n\n")
    assert stream.next_event() is None
    assert stream.retry() == 1500

def test_the_last_event_id_moves_only_when_a_blank_line_follows() -> None:
    stream = EventStream()
    stream.push(b"id: 7\ndata: a\n\nid: 8\ndata: b\n")
    assert stream.next_event() == Event("message", "a", "7")
    assert stream.next_event() is None
    assert stream.last_event_id() == "7"

def test_a_line_past_the_limit_ends_the_stream() -> None:
    stream = EventStream(EventLimits(max_line=8))
    stream.push(b"data: far too long\n\n")
    with pytest.raises(LimitError):
        stream.next_event()
    assert stream.next_event() is None
    with pytest.raises(InvalidError):
        stream.push(b"data: more\n\n")

def test_data_past_the_event_limit_ends_the_stream() -> None:
    stream = EventStream(EventLimits(max_event=4))
    stream.push(b"data: 12345\n\n")
    with pytest.raises(LimitError):
        stream.next_event()

def test_pushing_after_finish_is_refused() -> None:
    stream = EventStream()
    stream.finish()
    with pytest.raises(InvalidError):
        stream.push(b"data: a\n\n")

def test_events_under_one_long_id_share_it() -> None:
    long = "x" * 60_000
    read = events([f"id:{long}\ndata\n\ndata\n\nid:{long}y\ndata\n\nid:z\ndata\n\nid:{long}\ndata:1\n\n"])
    assert [event.id for event in read] == [long, long, long + "y", "z", long]
    assert read[0].id is read[1].id, "a peer that sets an ID once would have it copied for every event"
    assert read[4].data == "1"
