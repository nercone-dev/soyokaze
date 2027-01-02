"""Cookies, verified against RFC 6265 rather than against the implementation."""

import pytest

import soyokaze
from soyokaze import Cookie, CookieJar, Headers, Message, Method, Request, Response, SameSite, SetCookie, URL
from soyokaze.altsvc import AltSvc

def test_a_cookie_field_parses_into_its_pairs():
    cookie = Cookie.parse('a=1; b="quoted"; malformed; =unnamed; a=repeated')

    assert cookie.pairs() == [("a", "1"), ("b", "quoted")], "quotes unwrap, junk is skipped, the first repeat wins"
    assert cookie.get("a") == "1"
    assert cookie.get("missing") is None

def test_a_cookie_field_builds_back_out():
    cookie = Cookie()
    cookie.append("a", "1")
    cookie.append("b", "2")
    assert cookie.build() == "a=1; b=2"

def test_a_setcookie_parses_every_attribute():
    cookie = SetCookie.parse("sid=abc; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Max-Age=3600; Domain=.example.test; Path=/a; Secure; HttpOnly; SameSite=Lax")

    assert cookie.name == "sid"
    assert cookie.value == "abc"
    assert cookie.expires == "Sun, 06 Nov 1994 08:49:37 GMT"
    assert cookie.max_age == 3600
    assert cookie.domain == ".example.test"
    assert cookie.path == "/a"
    assert cookie.secure and cookie.http_only
    assert cookie.same_site == SameSite.LAX

def test_a_setcookie_without_equals_is_a_nameless_cookie():
    # RFC 6265bis §5.6 step 3: no "=" makes the name empty and the whole
    # name-value pair the value; step 4 trims both.
    cookie = SetCookie.parse("no pair here ; Path=/")
    assert cookie.name == ""
    assert cookie.value == "no pair here"
    assert cookie.path == "/"

def test_a_setcookie_with_a_control_character_is_refused():
    # RFC 6265bis §5.6 step 1.
    with pytest.raises(soyokaze.ProtocolError):
        SetCookie.parse("a=\x01")

def test_a_setcookie_builds_what_was_set():
    cookie = SetCookie("sid", "abc")
    cookie.max_age = 60
    cookie.path = "/"
    cookie.secure = True
    cookie.same_site = SameSite.STRICT

    assert cookie.build() == "sid=abc; Max-Age=60; Path=/; Secure; SameSite=Strict"

    cookie.max_age = None
    cookie.path = None
    cookie.secure = False
    cookie.same_site = None
    assert cookie.build() == "sid=abc"

def test_a_setcookie_value_that_could_break_out_is_refused():
    cookie = SetCookie("sid", "a;b")
    with pytest.raises(soyokaze.InvalidError):
        cookie.build()

def test_a_jar_returns_matching_cookies_and_forgets_deleted_ones():
    jar = CookieJar()
    url = URL("https://example.test/a/b")

    jar.learn(url, ["sid=abc; Path=/a", "other=1; Domain=elsewhere.test"])
    assert jar.cookie(url) == "sid=abc", "a cookie for another domain must not be sent"
    assert jar.cookie(URL("https://example.test/c")) is None, "the path must match"

    jar.learn(url, ["sid=abc; Path=/a; Max-Age=0"])
    assert jar.cookie(url) is None, "a Max-Age of zero deletes"

def test_a_secure_cookie_stays_off_plaintext():
    jar = CookieJar()
    secure = URL("https://example.test/")
    jar.learn(secure, ["sid=abc; Secure"])

    assert jar.cookie(secure) == "sid=abc"
    assert jar.cookie(URL("http://example.test/")) is None

def test_set_cookie_goes_onto_a_response_and_delete_zeroes_it():
    response = Response(200)
    response.set_cookie(SetCookie("sid", "abc"))
    assert response.headers.get("set-cookie") == "sid=abc"

    response.delete_cookie(SetCookie("sid", "abc"))
    values = response.headers.get_all("set-cookie")
    assert len(values) == 2, "RFC 6265bis §3: Set-Cookie fields are never folded together"
    assert values[0] == "sid=abc", "deleting adds a field rather than replacing the one already there"

    # RFC 6265bis §5.6.2: a Max-Age of zero or less expires the cookie at once.
    deletion = SetCookie.parse(values[1])
    assert deletion.name == "sid"
    assert deletion.value == ""
    assert deletion.max_age is not None and deletion.max_age <= 0

def test_a_deletion_names_the_cookie_it_deletes_by_its_domain_and_path():
    """RFC 6265bis §5.7: a stored cookie is only replaced by one with the same
    name, domain and path, so a deletion that dropped them would miss it."""
    cookie = SetCookie("sid", "abc")
    cookie.domain = "example.test"
    cookie.path = "/a"
    cookie.secure = True
    cookie.max_age = 3600

    expired = cookie.expired()

    assert (expired.name, expired.domain, expired.path) == ("sid", "example.test", "/a")
    assert expired.value == ""
    assert expired.max_age is not None and expired.max_age <= 0
    # RFC 6265bis §5.7 step 14: a secure cookie may only be overwritten from a
    # secure origin by a cookie that is itself secure.
    assert expired.secure
    assert (cookie.value, cookie.max_age) == ("abc", 3600), "the cookie it was made from is left alone"

def test_a_jar_that_receives_a_deletion_forgets_the_cookie():
    jar = CookieJar()
    url = URL("https://example.test/a/b")
    cookie = SetCookie("sid", "abc")
    cookie.path = "/a"

    jar.learn(url, [cookie.build()])
    assert jar.cookie(url) == "sid=abc"

    jar.learn(url, [cookie.expired().build()])
    assert jar.cookie(url) is None, "RFC 6265bis §5.7: an expired cookie is removed from the store"

def test_a_response_refuses_a_cookie_that_cannot_be_written_and_adds_nothing():
    response = Response(200)
    with pytest.raises(soyokaze.InvalidError):
        response.set_cookie(SetCookie("sid", "a;b"))
    assert "set-cookie" not in response.headers

# ---------------------------------------------------------------- conformance

def test_a_section_read_from_a_message_is_a_copy_that_outlives_it():
    """``message.headers`` copies the fields out, so it holds no memory of the
    message's and stays readable after the message is gone."""
    import gc

    def copied():
        message = soyokaze.Message.request(soyokaze.Method.GET, "/", soyokaze.Version.V1_1)
        message.append_header("x-marker", "A" * 40)
        return message.headers

    view = copied()
    gc.collect()

    # Churn the allocator, so a section that pointed into freed memory would
    # read something else back.
    keep = []
    for _ in range(200):
        other = soyokaze.Headers()
        for index in range(8):
            other.append(f"y-{index}", "Z" * 40)
        keep.append(other.build())
    for handle in keep:
        handle.release()

    assert view.len() == 1
    assert view.get("x-marker") == "A" * 40

def test_a_trailer_section_read_from_a_message_outlives_it_too():
    import gc

    def copied():
        message = soyokaze.Message.response(200, soyokaze.Version.V1_1)
        message.append_trailer("x-trailer", "kept")
        return message.trailers

    view = copied()
    gc.collect()

    assert view is not None
    assert view.get("x-trailer") == "kept"

def test_reading_a_messages_section_again_and_again_frees_nothing_of_it():
    message = soyokaze.Message.request(soyokaze.Method.GET, "/", soyokaze.Version.V1_1)

    for _ in range(64):
        view = message.headers
        assert view.len() == 0
        del view

    message.append_header("x-still-here", "1")
    assert message.header("x-still-here") == "1"

def test_a_cookie_may_only_be_scoped_to_a_domain_the_response_came_from():
    """RFC 6265 5.3: a Domain the request host does not domain-match is ignored."""
    jar = CookieJar()

    jar.learn(URL("https://evil.test/"), [
        "a=1; Domain=victim.test",
        "b=1; Domain=test",
        "c=1; Domain=evil.test.attacker.test",
    ])

    assert jar.cookie(URL("https://victim.test/")) is None
    assert jar.cookie(URL("https://other.test/")) is None
    assert jar.cookie(URL("https://evil.test/")) is None

def test_a_cookie_scoped_to_the_host_or_a_parent_of_it_is_kept():
    jar = CookieJar()
    jar.learn(URL("https://shop.example.test/"), ["a=1; Domain=example.test", "b=2", "c=3; Domain=shop.example.test"])

    sent = jar.cookie(URL("https://shop.example.test/"))
    assert "a=1" in sent and "b=2" in sent and "c=3" in sent

    parent = jar.cookie(URL("https://example.test/"))
    assert "a=1" in parent
    assert "b=2" not in parent and "c=3" not in parent

def test_a_jar_that_may_hold_nothing_holds_nothing():
    limits = soyokaze.Limits(max_cookies=0)
    jar = CookieJar(limits=limits)

    jar.learn(URL("https://example.test/"), ["a=1", "b=2"])

    assert jar.cookie(URL("https://example.test/")) is None

def test_a_client_jar_outlives_nothing_it_points_into():
    """The jar a client keeps is borrowed; holding it must hold the client."""
    import gc

    def borrowed():
        client = soyokaze.Client()
        return client.jar

    jar = borrowed()
    gc.collect()

    jar.learn(URL("https://example.test/"), ["a=1"])
    assert jar.cookie(URL("https://example.test/")) == "a=1"

def test_a_client_store_outlives_nothing_it_points_into():
    import gc

    def borrowed():
        client = soyokaze.Client()
        return client.store

    store = borrowed()
    gc.collect()

    store.learn("example.test", "max-age=31536000", secure=True)
    assert store.is_known_host("example.test")

def test_a_cookie_that_is_not_utf_8_does_not_hide_the_others():
    octets = b"a=1; b=\xff; c=3"
    assert Cookie.parse_bytes(octets).pairs() == [("a", "1"), ("c", "3")]

    request = Request(Method.GET, "/", headers=[("cookie", b"a=1; b=\xff"), ("cookie", "c=3")])
    assert request.cookies().pairs() == [("a", "1"), ("c", "3")]

def test_a_prepended_field_comes_first():
    headers = Headers([("accept", "*/*")])
    headers.prepend("Host", "example.test")
    assert headers.fields == [("host", b"example.test"), ("accept", b"*/*")]

def test_an_alternative_loses_the_freshness_its_age_used_up():
    # RFC 7838 §3.1: the Age of the response counts against max-age.
    field = AltSvc.parse('h2=":443"; ma=100; persist=1, h3="alt.test:8443"; ma=10')
    aged = field.aged(30)
    assert [(service.protocol, service.host, service.port, service.max_age, service.persist) for service in aged.services] == [("h2", None, 443, 70, True), ("h3", "alt.test", 8443, 0, False)]
    assert AltSvc.clear().aged(30).is_clear
