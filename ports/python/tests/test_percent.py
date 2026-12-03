"""Percent-encoding, the form format and Punycode, checked against RFC 3986
§2.1, the WHATWG URL Standard §5 and RFC 3492."""

import pytest

from soyokaze import Method, Request
from soyokaze.codecs.percent import Form, Percent
from soyokaze.codecs.punycode import Punycode

def test_a_triplet_decodes_in_either_case_and_a_stray_percent_stays():
    assert Percent.decode("%41%6a") == b"Aj"
    assert Percent.decode("%zz%4") == b"%zz%4"
    assert Percent.decode_text("%ff") == "�"

def test_encoding_uses_uppercase_digits_and_keeps_what_it_is_told():
    assert Percent.encode("a/b c", lambda octet: octet == ord("/")) == "%61/%62%20%63"
    assert Percent.encode("é", lambda octet: True) == "%C3%A9", "an octet past ASCII is always encoded"
    assert Percent.hex_value(ord("F")) == 15 and Percent.hex_value(ord("g")) is None
    assert Percent.form_safe(ord("*")) and not Percent.form_safe(ord(" "))

def test_a_failing_keep_raises_its_own_error():
    def refuse(octet: int) -> bool:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        Percent.encode("a", refuse)

def test_a_form_is_parsed_and_built_as_whatwg_specifies():
    assert Form.parse("a=1&&b&c=x+y%26z&a=2") == [("a", "1"), ("b", ""), ("c", "x y&z"), ("a", "2")]
    assert Form.build([("a", "1 2"), ("b", "")]) == "a=1+2&b="
    assert Form.parse(Form.build([("k", "v&w=z")])) == [("k", "v&w=z")]
    assert Form.encode_part("a b&") == "a+b%26" and Form.decode_part("a+b%26") == "a b&"

def test_pairs_go_after_the_query_and_before_the_fragment():
    assert Form.extend("/a", [("q", "1")]) == "/a?q=1"
    assert Form.extend("/a?x=1", [("q", "1")]) == "/a?x=1&q=1"
    assert Form.extend("https://h.test/a#f", [("q", "a b")]) == "https://h.test/a?q=a+b#f"
    assert Form.extend("/a?x#f", []) == "/a?x#f"

def test_a_request_reads_back_the_parameters_added_to_it():
    request = Request(Method.GET, "/search?page=2").with_params([("q", "a b&c")])
    request.add_params({"q": "second"})
    assert request.path() == "/search"
    assert request.query() == "page=2&q=a+b%26c&q=second"
    assert request.param("q") == "a b&c"
    assert len(request.params()) == 3

def test_punycode_encodes_as_rfc_3492_does():
    assert Punycode.encode("bücher") == "bcher-kva"
    assert Punycode.encode("abc") == "abc-"
    assert Punycode.digit(0) == "a" and Punycode.digit(26) == "0"
    with pytest.raises(ValueError):
        Punycode.digit(36)
