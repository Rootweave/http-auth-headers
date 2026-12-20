from __future__ import annotations

import pytest
from cases import AWS_SIGV4, EDGE, GREENBYTES, LENIENT, RFC, Expected

from http_auth_headers import AuthHeaderError, Challenge, parse_challenges, parse_credentials

ALL = GREENBYTES + RFC + EDGE


def simplify(challenges: list[Challenge]) -> Expected:
    return [(c.scheme, c.token68, list(c.param_list)) for c in challenges]


def test_suite_is_complete() -> None:
    assert len(GREENBYTES) == 32
    assert len({case_id for case_id, _, _ in ALL}) == len(ALL)
    assert set(LENIENT) <= {case_id for case_id, _, _ in ALL}


@pytest.mark.parametrize(("case_id", "fields", "expected"), ALL, ids=[case[0] for case in ALL])
def test_strict(case_id: str, fields: list[str], expected: Expected) -> None:
    value = fields[0] if len(fields) == 1 else fields
    if expected is None:
        with pytest.raises(AuthHeaderError):
            parse_challenges(value)
        return
    assert simplify(parse_challenges(value)) == expected


@pytest.mark.parametrize(("case_id", "fields", "expected"), ALL, ids=[case[0] for case in ALL])
def test_bytes(case_id: str, fields: list[str], expected: Expected) -> None:
    raw = [field.encode("iso-8859-1") for field in fields]
    if expected is None:
        with pytest.raises(AuthHeaderError):
            parse_challenges(raw)
        return
    assert simplify(parse_challenges(raw)) == expected


@pytest.mark.parametrize(("case_id", "fields", "expected"), ALL, ids=[case[0] for case in ALL])
def test_lenient(case_id: str, fields: list[str], expected: Expected) -> None:
    expected = LENIENT.get(case_id, expected)
    if expected is None:
        with pytest.raises(AuthHeaderError):
            parse_challenges(fields, strict=False)
        return
    assert simplify(parse_challenges(fields, strict=False)) == expected


@pytest.mark.parametrize(("case_id", "fields", "expected"), ALL, ids=[case[0] for case in ALL])
def test_serialization_round_trip(case_id: str, fields: list[str], expected: Expected) -> None:
    if expected is None:
        return
    try:
        challenges = parse_challenges(fields)
        text = ", ".join(str(c) for c in challenges)
    except AuthHeaderError:
        # Values outside printable ASCII cannot be serialized.
        assert any(ord(char) > 0x7E for field in fields for char in field)
        return
    assert simplify(parse_challenges(text)) == expected


def test_aws_sigv4_needs_lenient_mode() -> None:
    with pytest.raises(AuthHeaderError):
        parse_credentials(AWS_SIGV4)
    credentials = parse_credentials(AWS_SIGV4, strict=False)
    assert credentials.scheme == "aws4-hmac-sha256"
    assert dict(credentials.params) == {
        "credential": "AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request",
        "signedheaders": "content-type;host;x-amz-date",
        "signature": "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
    }
