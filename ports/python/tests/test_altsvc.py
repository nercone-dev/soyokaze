"""HTTP Alternative Services, verified against RFC 7838's grammar and its
examples."""

import time

import pytest

from soyokaze.altsvc import AltService, AltSvc, AltSvcCache, AltSvcLimits
from soyokaze.errors import InvalidError, ProtocolError

ORIGIN = "https://example.com:443"

def test_the_section_3_example_names_two_alternatives_in_order() -> None:
    # RFC 7838 §3: the order of alternatives is the server's preference.
    field = AltSvc.parse('h2="alt.example.com:8000", h2=":443"')
    assert not field.is_clear
    assert field.services == [AltService("h2", "alt.example.com", 8000), AltService("h2", None, 443)]

def test_ma_defaults_to_a_day_and_persist_only_counts_as_1() -> None:
    # RFC 7838 §3.1.
    assert AltService.MAX_AGE == 86400
    assert AltSvc.parse('h2=":443"').services[0].max_age == 86400
    assert AltSvc.parse('h2="alt.example.com:8000"; ma=3600').services[0].max_age == 3600
    service = AltSvc.parse('h2=":443"; ma=2592000; persist=1').services[0]
    assert service.persist and service.max_age == 2592000
    assert not AltSvc.parse('h2=":443"; persist=true').services[0].persist

def test_the_protocol_id_is_percent_decoded() -> None:
    # RFC 7838 §3's example, the ALPN id "w=x:y#z".
    service = AltService.parse('w%3Dx%3Ay#z=":443"')
    assert service is not None and service.protocol == "w=x:y#z"

def test_clear_stands_alone_and_is_case_sensitive() -> None:
    # RFC 7838 §3: Alt-Svc = clear / 1#alt-value; clear = %s"clear".
    assert AltSvc.parse("clear").is_clear
    with pytest.raises(ProtocolError):
        AltSvc.parse('clear, h2=":443"')
    with pytest.raises(ProtocolError):
        AltSvc.parse("Clear")

def test_one_unusable_alternative_does_not_hide_the_others() -> None:
    field = AltSvc.parse('h2="bad host:1", h3=":443"')
    assert field.services == [AltService("h3", None, 443)]
    with pytest.raises(ProtocolError):
        AltSvc.parse('h2="no-port"')

def test_unknown_parameters_are_ignored() -> None:
    # RFC 7838 §3: unknown parameters MUST be ignored.
    assert AltSvc.parse('h2=":443"; foo=bar; ma=60').services[0].max_age == 60

def test_an_empty_field_cannot_be_built() -> None:
    with pytest.raises(InvalidError):
        AltSvc([])

def test_a_new_field_replaces_what_the_origin_had() -> None:
    # RFC 7838 §3.
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h2=":8000", h3=":443"'))
    cache.learn(ORIGIN, AltSvc.parse('h2=":9000"'))
    assert cache.lookup(ORIGIN, "h3") is None
    found = cache.lookup(ORIGIN, "h2")
    assert found is not None and found.port == 9000

def test_clear_withdraws_every_alternative_of_the_origin() -> None:
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h3=":443"'))
    cache.learn(ORIGIN, AltSvc.clear())
    assert cache.is_empty()

def test_a_failed_alternative_is_forgotten_and_the_next_tried() -> None:
    # RFC 7838 §2.4.
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h3="a.example.com:1", h3="b.example.com:2"'))
    first = cache.lookup(ORIGIN, "h3")
    assert first is not None and first.host == "a.example.com"
    cache.forget(ORIGIN, first)
    second = cache.lookup(ORIGIN, "h3")
    assert second is not None and second.host == "b.example.com"

def test_only_persistent_alternatives_survive_a_network_change() -> None:
    # RFC 7838 §3.1.
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h3=":443"; persist=1, h2=":8443"'))
    cache.learn("https://other.example:443", AltSvc.parse('h3=":443"'))
    cache.network_changed()
    assert len(cache) == 1
    assert cache.lookup(ORIGIN, "h3") is not None
    assert cache.lookup(ORIGIN, "h2") is None

def test_an_alternative_with_no_freshness_is_not_stored() -> None:
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h3=":443"; ma=0'))
    assert cache.is_empty()

def test_an_alternative_expires_after_ma_seconds() -> None:
    # RFC 7838 §3.1: ma is how long the alternative is fresh.
    cache = AltSvcCache()
    cache.learn(ORIGIN, AltSvc.parse('h3=":443"; ma=1'))
    assert cache.lookup(ORIGIN, "h3") is not None
    time.sleep(1.2)
    assert cache.lookup(ORIGIN, "h3") is None
    assert cache.is_empty()

def test_the_limits_bound_what_is_kept() -> None:
    assert AltSvcCache().limits == AltSvcLimits()
    cache = AltSvcCache(AltSvcLimits(max_origins=1, max_per_origin=1))
    cache.learn(ORIGIN, AltSvc.parse('h3="a.example:1", h3="b.example:2"'))
    cache.learn("https://other.example:443", AltSvc.parse('h3=":443"'))
    assert len(cache) == 1
    nothing = AltSvcCache(AltSvcLimits(max_origins=0))
    nothing.learn(ORIGIN, AltSvc.parse('h3=":443"'))
    assert nothing.is_empty()

def test_the_same_alternative_ignores_freshness_and_persist() -> None:
    assert AltService("h3", None, 443, 10, True).same(AltService("h3", None, 443, 99, False))
    assert not AltService("h3", None, 443).same(AltService("h2", None, 443))

def test_alt_used_names_the_alternative() -> None:
    # RFC 7838 §5: Alt-Used = uri-host [ ":" port ]; an empty host in the
    # alt-authority is the origin's own (§3).
    assert AltService("h3", None, 8443).alt_used("example.com") == "example.com:8443"
    assert AltService("h3", "alt.example", 443).alt_used("example.com") == "alt.example:443"
    assert AltService("h3", "2001:db8::1", 443).alt_used("example.com") == "[2001:db8::1]:443"
