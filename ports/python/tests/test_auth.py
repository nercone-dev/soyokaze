"""HTTP authentication, verified against RFC 9110 §11, RFC 7617 (Basic) and
RFC 7616 (Digest), with the RFCs' own examples."""

import pytest

from soyokaze.auth import Challenge, Credentials, Digest, DigestAlgorithm
from soyokaze.errors import InvalidError, ProtocolError

MUFASA_NONCE = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
MUFASA_OPAQUE = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"
MUFASA_CNONCE = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

def mufasa_challenges() -> list:
    """The two challenges of RFC 7616 §3.9.1, as one field value."""
    one = f'Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm={{}}, nonce="{MUFASA_NONCE}", opaque="{MUFASA_OPAQUE}"'
    return Challenge.parse_all(one.format("SHA-256") + ", " + one.format("MD5"))

def directives(value: str) -> Challenge:
    """An Authorization value read back with the challenge grammar
    (RFC 9110 §11.4: credentials share it)."""
    read = Challenge.parse_all(value)
    assert len(read) == 1, value
    return read[0]

def test_the_rfc_7617_basic_example_is_reproduced() -> None:
    assert Credentials("Aladdin", "open sesame").basic() == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="

def test_basic_sends_utf_8_as_rfc_7617_section_2_1_shows() -> None:
    assert Credentials("test", "123£").basic() == "Basic dGVzdDoxMjPCow=="

def test_a_basic_user_id_with_a_colon_or_a_control_character_is_refused() -> None:
    # RFC 7617 §2.
    with pytest.raises(InvalidError):
        Credentials("a:b", "x").basic()
    with pytest.raises(InvalidError):
        Credentials("Aladdin", "open\x00sesame").basic()

def test_the_password_never_appears_in_the_representation() -> None:
    shown = repr(Credentials("Aladdin", "open sesame"))
    assert "Aladdin" in shown
    assert "open sesame" not in shown

def test_the_rfc_7616_challenges_are_read_case_insensitively_and_unquoted() -> None:
    challenges = mufasa_challenges()
    assert len(challenges) == 2
    # RFC 9110 §11.1 and §11.2: schemes and parameter names are case-insensitive.
    assert challenges[0].scheme == "digest"
    assert challenges[0].param("REALM") == "http-auth@example.org"
    assert challenges[0].param("qop") == "auth, auth-int"
    assert challenges[0].token68 is None

def test_a_token68_challenge_and_a_malformed_one_beside_a_good_one() -> None:
    # RFC 9110 §11.2: auth-scheme [ 1*SP ( token68 / #auth-param ) ].
    challenges = Challenge.parse_all('Negotiate abc==, Basic realm="a", Broken realm="unterminated')
    assert [challenge.scheme for challenge in challenges] == ["negotiate", "basic"]
    assert challenges[0].token68 == "abc=="

def test_sha_256_is_preferred_over_md5_and_both_over_basic() -> None:
    # RFC 7616 §3.7.
    sha, md5 = mufasa_challenges()
    basic = Challenge("basic", params=[("realm", "x")])
    assert Challenge.preferred([basic, md5, sha]) is sha
    assert Challenge.preferred([basic, md5]) is md5
    assert Challenge.preferred([Challenge("negotiate", token68="abc")]) is None
    assert Challenge.preferred([]) is None

@pytest.mark.parametrize("index, response", [
    (0, "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"),
    (1, "8ca523f5e9506fed4657c9700eebdbec"),
])
def test_the_rfc_7616_section_3_9_1_responses_are_reproduced(index: int, response: str) -> None:
    digest = Digest.from_challenge(mufasa_challenges()[index])
    assert digest.realm == "http-auth@example.org"
    assert digest.nonce == MUFASA_NONCE
    assert digest.opaque == MUFASA_OPAQUE
    assert digest.qop == ["auth", "auth-int"]

    value = digest.authorization(Credentials("Mufasa", "Circle of Life"), "GET", "/dir/index.html", 1, MUFASA_CNONCE)
    sent = directives(value)
    assert sent.scheme == "digest"
    assert sent.param("response") == response
    assert sent.param("username") == "Mufasa"
    assert sent.param("uri") == "/dir/index.html"
    assert sent.param("nc") == "00000001"
    assert sent.param("cnonce") == MUFASA_CNONCE
    assert sent.param("qop") == "auth"
    assert sent.param("opaque") == MUFASA_OPAQUE
    # RFC 7616 §3.4: algorithm, qop and nc are not quoted.
    assert ", qop=auth" in value and "nc=00000001" in value

def test_a_challenge_without_algorithm_is_md5() -> None:
    # RFC 7616 §3.3.
    digest = Digest.from_challenge(Challenge("digest", params=[("realm", "r"), ("nonce", "n")]))
    assert digest.algorithm == DigestAlgorithm.MD5
    assert digest.qop == []

def test_a_digest_challenge_the_library_cannot_answer_is_refused() -> None:
    with pytest.raises(InvalidError):
        Digest.from_challenge(Challenge("basic", params=[("realm", "r")]))
    with pytest.raises(ProtocolError):
        Digest.from_challenge(Challenge("digest", params=[("realm", "r")]))
    with pytest.raises(ProtocolError):
        # RFC 7616 §3.3: only auth-int offered, which this library does not answer.
        Digest.from_challenge(Challenge("digest", params=[("realm", "r"), ("nonce", "n"), ("qop", "auth-int")]))

def test_the_nonce_count_starts_at_one() -> None:
    digest = Digest.from_challenge(mufasa_challenges()[0])
    with pytest.raises(InvalidError):
        digest.authorization(Credentials("Mufasa", "Circle of Life"), "GET", "/", 0, MUFASA_CNONCE)

def test_a_userhash_challenge_sends_the_hashed_user_name() -> None:
    # RFC 7616 §3.4.4: username = H(username ":" realm), with userhash=true.
    challenge = Challenge("digest", params=[("realm", "api@example.org"), ("nonce", "n"), ("qop", "auth"), ("algorithm", "SHA-256"), ("userhash", "true")])
    digest = Digest.from_challenge(challenge)
    assert digest.userhash
    sent = directives(digest.authorization(Credentials("Jäsøn Doe", "Secret, or not?"), "GET", "/doe.json", 1, "abc"))
    assert sent.param("username") == DigestAlgorithm.SHA256.digest(["Jäsøn Doe", "api@example.org"])
    assert sent.param("userhash") == "true"

def test_a_client_nonce_is_fresh_lowercase_hex() -> None:
    first, second = Digest.cnonce(), Digest.cnonce()
    assert len(first) == Digest.CNONCE_SIZE * 2
    assert all(character in "0123456789abcdef" for character in first)
    assert first != second

def test_the_algorithm_names_follow_the_rfc_7616_registry() -> None:
    # RFC 7616 §6.1, compared case-insensitively.
    assert DigestAlgorithm.parse("md5-SESS") == DigestAlgorithm.MD5_SESS
    assert DigestAlgorithm.parse("SHA-512-256") is None
    assert DigestAlgorithm.SHA256_SESS.as_str() == "SHA-256-sess"
    assert DigestAlgorithm.SHA256_SESS.is_session() and not DigestAlgorithm.MD5.is_session()
    assert DigestAlgorithm.SHA256.strength() > DigestAlgorithm.MD5.strength()
