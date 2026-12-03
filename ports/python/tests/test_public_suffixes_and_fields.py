"""Public suffixes in the cookie jar, and the never-indexed mark of HPACK and
QPACK, checked against RFC 6265, the Public Suffix List format, RFC 7541 and
RFC 9204."""

from typing import List

import pytest

from soyokaze.cookies import BundledSuffixes, CookieJar
from soyokaze.codecs import hpack, qpack
from soyokaze.codecs.fields import HeaderField
from soyokaze.types import URL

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
    assert jar.is_public_suffix("com")
    assert jar.is_public_suffix("co.uk") == BundledSuffixes.AVAILABLE, "a new jar starts from the built-in list, or a single label without it"

    jar.set_public_suffixes(LIST)
    assert jar.is_public_suffix("co.uk")
    assert jar.is_public_suffix("test.ck"), "*.ck covers any one label under ck"
    assert not jar.is_public_suffix("www.ck"), "!www.ck takes it out again"
    assert not jar.is_public_suffix("example.com")

def test_a_never_indexed_field_is_decoded_marked_and_forwarded_marked() -> None:
    # RFC 7541 C.2.3: "password: secret" as a literal never indexed.
    block = bytes.fromhex("100870617373776f726406736563726574")
    decoded: List[HeaderField] = hpack.Decoder().decode(block)
    assert decoded == [HeaderField("password", "secret", never_indexed=True)]

    forwarded = hpack.Encoder().encode(decoded)
    assert forwarded[0] & 0xF0 == 0x10, "RFC 7541 6.2.3: intermediaries use the same representation"

    encoder, decoder = qpack.Encoder(), qpack.Decoder()
    section, instructions = encoder.encode(0, decoded)
    assert instructions == b""
    fields, _ = decoder.decode(0, section)
    assert fields == decoded, "RFC 9204 4.5.4: the N bit survives"

def test_an_unmarked_field_carries_no_mark() -> None:
    encoder = hpack.Encoder()
    fields = [HeaderField("x-plain", "v")]
    assert hpack.Decoder().decode(encoder.encode(fields)) == fields

# ----------------------------------------------- the built-in suffix list

def test_the_built_in_list_says_which_copy_it_is() -> None:
    if not BundledSuffixes.AVAILABLE:
        assert (BundledSuffixes.SOURCE, BundledSuffixes.DATE, BundledSuffixes.SHA256) == ("", "", "")
        return
    assert len(BundledSuffixes.DATE) == len("YYYY-MM-DD")
    assert len(BundledSuffixes.SHA256) == 64 and all(digit in "0123456789abcdef" for digit in BundledSuffixes.SHA256)
    assert BundledSuffixes.SOURCE

@pytest.mark.skipif(not BundledSuffixes.AVAILABLE, reason="the library was built without the list")
@pytest.mark.parametrize("domain, suffix", [
    # The Public Suffix List's own algorithm (https://publicsuffix.org/list/):
    # the longest matching rule, a wildcard, and an exception to it.
    ("www.example.co.uk", "co.uk"),
    ("example.com", "com"),
    ("a.b.test.ck", "test.ck"),
    ("www.ck", "ck"),
    ("unlisted", "unlisted"),
])
def test_the_built_in_list_finds_the_public_suffix(domain: str, suffix: str) -> None:
    assert BundledSuffixes.public_suffix(domain) == suffix
    assert BundledSuffixes.is_public_suffix(suffix)

@pytest.mark.skipif(not BundledSuffixes.AVAILABLE, reason="the library was built without the list")
def test_a_registrable_domain_is_not_a_public_suffix() -> None:
    assert not BundledSuffixes.is_public_suffix("example.co.uk")
    assert not BundledSuffixes.is_public_suffix("www.ck")
    assert not BundledSuffixes.is_public_suffix("")
