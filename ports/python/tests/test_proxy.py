"""Proxy settings, verified against RFC 3986 (the URL a proxy is written as),
RFC 7617 (Basic credentials) and the curl conventions the crate documents
for the ``http_proxy`` family of variables. The tunnel handshake is not
bound, so it is not tested here."""

import ipaddress

import pytest

from soyokaze.errors import InvalidError
from soyokaze.proxy import NoProxy, Proxy, ProxyCredentials, ProxyEnvironment, ProxyScheme, ProxyTarget

def test_a_proxy_url_is_read_with_its_percent_decoded_credentials() -> None:
    # RFC 3986 §3.2.1: the userinfo is percent-decoded.
    proxy = Proxy.parse("http://Aladdin:open%20sesame@proxy.example:3128")
    assert (proxy.scheme, proxy.host, proxy.port) == (ProxyScheme.HTTP, "proxy.example", 3128)
    assert proxy.credentials == ProxyCredentials("Aladdin", "open sesame")
    # RFC 7617 §2's example.
    assert proxy.authorization() == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="

def test_the_password_never_appears_in_a_representation_or_an_error() -> None:
    proxy = Proxy.parse("http://user:hunter2@proxy.example")
    assert "hunter2" not in repr(proxy)
    assert "hunter2" not in repr(proxy.credentials)
    with pytest.raises(InvalidError) as refused:
        Proxy.parse("http://user:hunter2@proxy.example/path")
    assert "hunter2" not in str(refused.value)

def test_a_missing_port_is_the_schemes_default() -> None:
    # RFC 9110 §4.2.1 and §4.2.2 for http and https; IANA's 1080 for SOCKS.
    assert Proxy.parse("http://proxy.example").port == 80
    assert Proxy.parse("https://proxy.example").port == 443
    assert Proxy.parse("socks5://proxy.example").port == 1080
    assert Proxy.parse("proxy.example:3128").scheme == ProxyScheme.HTTP

def test_an_ipv6_host_is_bracketed_in_the_url_and_held_without() -> None:
    # RFC 3986 §3.2.2.
    proxy = Proxy.parse("socks5h://[::1]:9050")
    assert (proxy.scheme, proxy.host, proxy.port) == (ProxyScheme.SOCKS5H, "::1", 9050)
    assert proxy.credentials is None and proxy.authorization() is None

@pytest.mark.parametrize("url", ["ftp://proxy.example", "http://proxy.example/path", "http://", "http://proxy.example:0", "http://proxy.example:65536"])
def test_what_is_not_a_proxy_url_is_refused(url: str) -> None:
    with pytest.raises(InvalidError):
        Proxy.parse(url)

def test_a_proxy_built_from_its_parts_equals_the_one_parsed() -> None:
    built = Proxy(ProxyScheme.HTTPS, "proxy.example", 8443, ProxyCredentials("u", "p"))
    assert built == Proxy.parse("https://u:p@proxy.example:8443")

def test_the_schemes_are_named_and_compared_as_rfc_3986_says() -> None:
    # RFC 3986 §3.1: schemes are case-insensitive.
    assert ProxyScheme.from_name("SOCKS5H") == ProxyScheme.SOCKS5H
    assert ProxyScheme.from_name("socks4") is None
    assert ProxyScheme.SOCKS5.as_str() == "socks5"
    assert not ProxyScheme.SOCKS5.resolves_remotely()
    assert ProxyScheme.SOCKS5H.resolves_remotely()

def test_userinfo_splits_at_the_first_colon() -> None:
    assert ProxyCredentials.from_userinfo("u:a:b%40c") == ProxyCredentials("u", "a:b@c")
    with pytest.raises(InvalidError):
        ProxyCredentials("a:b", "p").basic()

def test_a_target_is_an_address_or_a_host_name() -> None:
    target = ProxyTarget("[2001:db8::1]")
    assert target.is_ip and target.ip == ipaddress.ip_address("2001:db8::1")
    # RFC 9112 §3.2.3 authority-form, RFC 3986 §3.2.2 brackets.
    assert target.authority(443) == "[2001:db8::1]:443"
    assert ProxyTarget("www.example").authority(80) == "www.example:80"
    with pytest.raises(InvalidError):
        ProxyTarget("evil\r\nhost")
    with pytest.raises(InvalidError):
        ProxyTarget("a" * (ProxyTarget.MAX_NAME + 1))
    assert ProxyTarget.parse_port("65535") == 65535
    assert ProxyTarget.parse_port("0") is None
    assert ProxyTarget.parse_port("+80") is None

def test_a_no_proxy_name_covers_its_subdomains_only() -> None:
    names = NoProxy("example.com, .other.example, 10.0.0.0/8, [::1]:8080")
    assert len(names) == 4
    assert names.matches("example.com", 80)
    assert names.matches("a.example.com", 80)
    assert not names.matches("badexample.com", 80)
    assert names.matches("www.other.example", 443)
    assert names.matches("10.20.30.40", 80)
    assert not names.matches("11.0.0.1", 80)
    assert names.matches("[::1]", 8080) and not names.matches("[::1]", 8081)
    assert NoProxy("*").matches("anything.test", 1)

def test_the_environment_never_reads_the_uppercase_http_proxy() -> None:
    # httpoxy (CVE-2016-5385).
    assert ProxyEnvironment.HTTP == ["http_proxy"]
    environment = ProxyEnvironment.from_lookup({"HTTP_PROXY": "http://attacker.example"}.get)
    assert environment.http is None
    assert environment.select("http", "www.example", 80) is None

def test_the_lowercase_name_wins_and_each_scheme_falls_back_to_all() -> None:
    variables = {
        "https_proxy": "http://secure.example:3128",
        "HTTPS_PROXY": "http://ignored.example",
        "ALL_PROXY": "socks5h://all.example",
        "no_proxy": "internal.example",
    }
    environment = ProxyEnvironment.from_lookup(variables.get)
    chosen = environment.select("wss", "www.example", 443)
    assert chosen is not None and chosen.host == "secure.example"
    fallback = environment.select("http", "www.example", 80)
    assert fallback is not None and fallback.host == "all.example"
    assert environment.select("http", "a.internal.example", 80) is None
    assert environment.select("ftp", "www.example", 21) is None

def test_an_unreadable_proxy_variable_is_named_in_the_error() -> None:
    with pytest.raises(InvalidError) as refused:
        ProxyEnvironment.from_lookup({"https_proxy": "ftp://nowhere"}.get)
    assert "https_proxy" in str(refused.value)

def test_an_empty_variable_counts_as_unset() -> None:
    environment = ProxyEnvironment.from_lookup({"http_proxy": "  ", "all_proxy": "http://all.example"}.get)
    assert environment.http is None and environment.all is not None

def test_an_exception_in_the_lookup_is_raised_to_the_caller() -> None:
    def lookup(name: str) -> None:
        raise KeyError(name)
    with pytest.raises(KeyError):
        ProxyEnvironment.from_lookup(lookup)

def test_an_environment_built_by_hand_selects_as_one_read() -> None:
    environment = ProxyEnvironment(http=Proxy.parse("http://p.example:1"), no_proxy=NoProxy("direct.example"))
    chosen = environment.select("http", "www.example", 80)
    assert chosen is not None and chosen.port == 1
    assert environment.select("http", "direct.example", 80) is None
    assert len(environment.no_proxy) == 1

def test_the_process_environment_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("all_proxy", "socks5://from-env.example:1080")
    for name in ("http_proxy", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    environment = ProxyEnvironment.read()
    chosen = environment.select("https", "www.example", 443)
    assert chosen is not None and chosen.host == "from-env.example"
