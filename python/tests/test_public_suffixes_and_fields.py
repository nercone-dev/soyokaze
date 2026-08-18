"""Public suffixes in the cookie jar, and the never-indexed mark of HPACK and
QPACK, checked against RFC 6265, the Public Suffix List format, RFC 7541 and
RFC 9204."""

from typing import List

from soyokaze.cookies import CookieJar
from soyokaze.helpers import hpack, qpack
from soyokaze.helpers.fields import HeaderField
from soyokaze.models import URL

LIST: str = """\
// a fragment of the list format
com
co.uk
*.ck
!www.ck
github.io  anything after whitespace is not the rule
"""

def test_a_cookie_scoped_to_a_public_suffix_is_ignored() -> None:
    jar = CookieJar()
    jar.set_public_suffixes(LIST)

    jar.learn(URL("https://evil.example.co.uk/"), ["tossed=1; Domain=co.uk"])
    assert len(jar) == 0, "RFC 6265 5.3 step 5: a public suffix Domain is ignored"

    jar.learn(URL("https://www.example.co.uk/"), ["kept=1; Domain=example.co.uk"])
    assert jar.cookie(URL("https://shop.example.co.uk/")) == "kept=1"

def test_a_public_suffix_host_gets_a_host_only_cookie() -> None:
    jar = CookieJar()
    jar.set_public_suffixes(LIST)

    jar.learn(URL("https://github.io/"), ["a=1; Domain=github.io"])
    assert [entry.host_only for entry in jar.entries()] == [True]
    assert jar.cookie(URL("https://user.github.io/")) is None

def test_the_list_follows_its_wildcard_and_exception_rules() -> None:
    jar = CookieJar()
    assert jar.is_public_suffix("com") and not jar.is_public_suffix("co.uk"), "with no list only a single label is"

    jar.set_public_suffixes(LIST)
    assert jar.is_public_suffix("co.uk")
    assert jar.is_public_suffix("test.ck"), "*.ck covers any one label under ck"
    assert not jar.is_public_suffix("www.ck"), "!www.ck takes it out again"
    assert not jar.is_public_suffix("example.com")

def test_a_never_indexed_field_is_decoded_marked_and_forwarded_marked() -> None:
    # RFC 7541 C.2.3: "password: secret" as a literal never indexed.
    block = bytes.fromhex("100870617373776f726406736563726574")
    decoded: List[HeaderField] = hpack.Decoder().decode_fields(block)
    assert decoded == [HeaderField("password", "secret", never_indexed=True)]

    forwarded = hpack.Encoder().encode_fields(decoded)
    assert forwarded[0] & 0xF0 == 0x10, "RFC 7541 6.2.3: intermediaries use the same representation"

    encoder, decoder = qpack.Encoder(), qpack.Decoder()
    section, instructions = encoder.encode_fields(0, decoded)
    assert instructions == b""
    fields, _ = decoder.decode_fields(0, section)
    assert fields == decoded, "RFC 9204 4.5.4: the N bit survives"

def test_an_unmarked_field_carries_no_mark() -> None:
    encoder = hpack.Encoder()
    fields = [HeaderField("x-plain", "v")]
    assert hpack.Decoder().decode_fields(encoder.encode_fields(fields)) == fields
