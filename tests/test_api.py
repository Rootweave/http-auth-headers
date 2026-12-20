from __future__ import annotations

import pytest

from http_auth_headers import (
    AuthHeaderError,
    Challenge,
    Credentials,
    build_challenge,
    build_challenges,
    build_credentials,
    decode_basic,
    encode_basic,
    find_challenge,
    parse_auth_params,
    parse_challenges,
    parse_credentials,
)


def test_challenge_accessors() -> None:
    (challenge,) = parse_challenges('Bearer realm="api", Scope="a b", error=invalid_token')
    assert isinstance(challenge, Challenge)
    assert challenge.scheme == "bearer"
    assert challenge.realm == "api"
    assert challenge.get("SCOPE") == "a b"
    assert challenge.get("missing") is None
    assert challenge.get("missing", "x") == "x"
    assert challenge.token68 is None
    assert (
        repr(challenge)
        == "Challenge(scheme='bearer', params={'realm': 'api', 'scope': 'a b', 'error': 'invalid_token'})"
    )
    assert str(challenge) == 'bearer realm="api", scope="a b", error="invalid_token"'
    with pytest.raises(TypeError):
        challenge.params["realm"] = "x"  # type: ignore[index]


def test_token68_accessors() -> None:
    (challenge,) = parse_challenges("Negotiate abc+/=")
    assert challenge.token68 == "abc+/="
    assert challenge.params == {}
    assert challenge.realm is None
    assert repr(challenge) == "Challenge(scheme='negotiate', token68='abc+/=')"
    assert str(challenge) == "negotiate abc+/="


def test_equality_and_hash() -> None:
    first = parse_challenges('Basic realm="x"')[0]
    second = parse_challenges("BASIC REALM=x")[0]
    assert first == second
    assert len({first, second}) == 1
    assert first != parse_credentials('Basic realm="x"')


def test_find_challenge() -> None:
    challenges = parse_challenges('Newauth realm="a", Basic realm="b", Basic realm="c"')
    found = find_challenge(challenges, "BASIC")
    assert found is not None and found.realm == "b"
    assert find_challenge(challenges, "bearer") is None


def test_multiple_fields_and_iterables() -> None:
    fields = ('Basic realm="a"', b'Bearer realm="b"')
    assert [c.scheme for c in parse_challenges(fields)] == ["basic", "bearer"]
    assert [c.scheme for c in parse_challenges(iter(fields))] == ["basic", "bearer"]
    assert parse_challenges([]) == []
    with pytest.raises(TypeError):
        parse_challenges(42)  # type: ignore[arg-type]


def test_parse_credentials() -> None:
    credentials = parse_credentials("Bearer mF_9.B5f-4.1JqM")
    assert isinstance(credentials, Credentials)
    assert (credentials.scheme, credentials.token68) == ("bearer", "mF_9.B5f-4.1JqM")
    digest = parse_credentials(
        'Digest username="Mufasa", realm="http-auth@example.org", uri="/dir/index.html", '
        'algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, '
        'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, '
        'response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1", '
        'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
    )
    assert digest.get("username") == "Mufasa"
    assert digest.get("nc") == "00000001"
    assert len(digest.param_list) == 10
    assert str(parse_credentials(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")) == "basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    for bad in ("", "Basic a, Bearer b", "Basic a b", ", Basic abc", "Basic abc,", "Basic abc, ,", "=x"):
        with pytest.raises(AuthHeaderError):
            parse_credentials(bad)
    assert parse_credentials(", Basic abc,", strict=False).token68 == "abc"
    assert parse_credentials("Digest a=b,, c=d").params == {"a": "b", "c": "d"}
    with pytest.raises(TypeError):
        parse_credentials(["Basic a"])  # type: ignore[arg-type]


def test_parse_auth_params() -> None:
    value = 'nextnonce="abc", qop=auth, rspauth="d", cnonce="e", nc=00000001'
    assert parse_auth_params(value) == {
        "nextnonce": "abc",
        "qop": "auth",
        "rspauth": "d",
        "cnonce": "e",
        "nc": "00000001",
    }
    assert parse_auth_params("") == {}
    assert parse_auth_params(b", a=b ,") == {"a": "b"}
    for bad in ("a", "a=b c", "a=b, c", 'a="b'):
        with pytest.raises(AuthHeaderError):
            parse_auth_params(bad)
    assert parse_auth_params('a="b', strict=False) == {"a": "b"}
    with pytest.raises(TypeError):
        parse_auth_params(None)  # type: ignore[arg-type]


def test_lenient_rejects_control_characters_in_unquoted_values() -> None:
    with pytest.raises(AuthHeaderError):
        parse_challenges("Basic realm=a\x00b", strict=False)
    assert parse_challenges("Basic realm=a b\tc ", strict=False)[0].realm == "a b\tc"


def test_strict_error_messages() -> None:
    with pytest.raises(AuthHeaderError, match="position"):
        parse_challenges('Basic realm="a" x')
    with pytest.raises(AuthHeaderError, match="unterminated"):
        parse_challenges('Basic realm="a\\')
    assert parse_challenges('Basic realm="x\\', strict=False)[0].realm == "x\\"
    with pytest.raises(AuthHeaderError, match="quoted-pair"):
        parse_challenges('Basic realm="a\\\x00"')


def test_build_challenge() -> None:
    assert build_challenge("Basic", {"realm": "simple"}) == 'Basic realm="simple"'
    assert build_challenge("Newauth") == "Newauth"
    assert build_challenge("Negotiate", token68="abc==") == "Negotiate abc=="
    assert build_challenge("A", {"t": 'say "hi"\\'}) == 'A t="say \\"hi\\"\\\\"'
    assert build_challenges(parse_challenges('Basic realm="a", Bearer')) == 'basic realm="a", bearer'


@pytest.mark.parametrize(
    ("args", "kwargs"),
    [
        (("Bad scheme",), {}),
        (("",), {}),
        (("A", {"bad name": "x"}), {}),
        (("A", {"a": "x", "A": "y"}), {}),
        (("A", {"a": "x\r\nSet-Cookie: y"}), {}),
        (("A", {"a": "ä"}), {}),
        (("A",), {"token68": "a b"}),
        (("A",), {"token68": ""}),
        (("A", {"a": "b"}), {"token68": "abc"}),
    ],
)
def test_build_rejects(args: tuple, kwargs: dict) -> None:
    with pytest.raises(AuthHeaderError):
        build_challenge(*args, **kwargs)
    with pytest.raises(AuthHeaderError):
        build_credentials(*args, **kwargs)


def test_build_type_errors() -> None:
    with pytest.raises(TypeError):
        build_challenge("A", {"a": 1})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        build_challenge(5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_challenge("A", {5: "x"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        encode_basic(["a:b"], "pw")  # type: ignore[arg-type]


def test_second_review_fixes() -> None:
    (challenge,) = parse_challenges('Kerberos key="v"')
    assert challenge.get("KEY") == "v"
    assert challenge.get("\u212aey") is None
    assert find_challenge([challenge], "\u212aerberos") is None
    with pytest.raises(AuthHeaderError):
        str(parse_challenges('Basic realm="\u00e4"')[0])
    with pytest.raises(AuthHeaderError):
        encode_basic("a\ud83d", "\ude00")
    import base64

    assert decode_basic("Basic " + base64.b64encode(b"\xef\xbb\xbfadmin:pw").decode()) == ("\ufeffadmin", "pw")


def test_basic() -> None:
    assert encode_basic("Aladdin", "open sesame") == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    assert decode_basic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==") == ("Aladdin", "open sesame")
    assert decode_basic(parse_credentials("basic dGVzdDoxMjPCow==")) == ("test", "123£")  # RFC 7617 2.1
    assert decode_basic(encode_basic("ä", "p:w")) == ("ä", "p:w")
    assert decode_basic("Basic " + __import__("base64").b64encode(b"\xe4:x").decode()) == ("ä", "x")
    assert decode_basic("Basic Og==") == ("", "")


@pytest.mark.parametrize(
    "value", ["Bearer abc", "Basic", 'Basic realm="x"', "Basic !!!!", "Basic YWJj", "Basic YTpiAGM=", "Basic abc"]
)
def test_decode_basic_rejects(value: str) -> None:
    with pytest.raises(AuthHeaderError):
        decode_basic(value)


@pytest.mark.parametrize(("user", "password"), [("a:b", "c"), ("a\nb", "c"), ("a", "b\x00"), ("\ud800", "x")])
def test_encode_basic_rejects(user: str, password: str) -> None:
    with pytest.raises(AuthHeaderError):
        encode_basic(user, password)
