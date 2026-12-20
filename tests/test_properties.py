"""Property-based tests: invariants that must hold for every input."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from http_auth_headers import (
    AuthHeaderError,
    build_challenge,
    decode_basic,
    encode_basic,
    parse_auth_params,
    parse_challenges,
    parse_credentials,
)

GRAMMAR = st.text(
    alphabet=st.sampled_from(["a", "B", "0", "=", ",", " ", "\t", '"', "\\", "/", "+", "-", "'", "ä", "\x00", "\n"])
)
SCHEMES = st.sampled_from(["Basic", "Bearer", "Digest", "Negotiate", "DPoP", "x"])
NAMES = st.from_regex(r"[a-z][a-z0-9_-]{0,8}", fullmatch=True)
PRINTABLE = st.text(alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E) | st.just("\t"))


@st.composite
def headers(draw: st.DrawFn) -> str:
    parts = []
    for _ in range(draw(st.integers(0, 3))):
        scheme = draw(SCHEMES)
        kind = draw(st.integers(0, 2))
        if kind == 0:
            parts.append(scheme)
        elif kind == 1:
            parts.append(scheme + " " + draw(st.from_regex(r"[A-Za-z0-9+/]{1,12}={0,2}", fullmatch=True)))
        else:
            params = draw(
                st.dictionaries(NAMES, PRINTABLE | st.from_regex(r"[a-z0-9]{1,5}", fullmatch=True), max_size=3)
            )
            body = ", ".join(
                f"{k}={v}" if v.isalnum() else f"{k}=" + '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
                for k, v in params.items()
            )
            parts.append(scheme + (" " + body if body else ""))
    return draw(st.sampled_from([", ", ",", " , ", ",, "])).join(parts)


ANY = st.one_of(GRAMMAR, st.text(), headers())


@settings(max_examples=3000)
@given(ANY, st.booleans())
def test_parse_only_raises_its_own_error(value: str, strict: bool) -> None:
    for parse in (parse_challenges, parse_credentials, parse_auth_params):
        try:
            parse(value, strict=strict)
        except AuthHeaderError:
            pass


@settings(max_examples=3000)
@given(ANY)
def test_lenient_agrees_with_strict(value: str) -> None:
    try:
        strict = parse_challenges(value)
    except AuthHeaderError:
        return
    assert parse_challenges(value, strict=False) == strict
    for challenge in strict:
        assert (challenge.token68 is None) or not challenge.params


@settings(max_examples=2000)
@given(st.lists(headers().filter(bool), max_size=3))
def test_generated_headers_parse(fields: list[str]) -> None:
    combined = parse_challenges(fields)
    assert combined == [challenge for field in fields for challenge in parse_challenges(field)]


@settings(max_examples=2000)
@given(SCHEMES, st.dictionaries(NAMES, PRINTABLE, max_size=4))
def test_build_round_trips(scheme: str, params: dict[str, str]) -> None:
    text = build_challenge(scheme, params)
    (challenge,) = parse_challenges(text)
    assert challenge.scheme == scheme.lower()
    assert dict(challenge.params) == params
    # Several challenges in one field, too.
    both = parse_challenges(text + ", " + text)
    assert both == [challenge, challenge]


@settings(max_examples=1000)
@given(
    st.text().filter(lambda t: ":" not in t),
    st.text(),
)
def test_basic_round_trips(user: str, password: str) -> None:
    try:
        header = encode_basic(user, password)
    except AuthHeaderError:
        return
    assert decode_basic(header) == (user, password)
