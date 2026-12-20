"""Parse and build HTTP authentication headers (RFC 9110 section 11).

>>> from http_auth_headers import parse_challenges, find_challenge
>>> challenges = parse_challenges('Newauth realm="apps", type=1, title="Login to \\\\"apps\\\\"", Basic realm="simple"')
>>> [(c.scheme, dict(c.params)) for c in challenges]
[('newauth', {'realm': 'apps', 'type': '1', 'title': 'Login to "apps"'}), ('basic', {'realm': 'simple'})]
>>> find_challenge(challenges, "Basic").realm
'simple'
"""

from __future__ import annotations

from ._build import build_challenge, build_challenges, build_credentials, decode_basic, encode_basic
from ._parse import (
    AuthHeaderError,
    Challenge,
    Credentials,
    find_challenge,
    parse_auth_params,
    parse_challenges,
    parse_credentials,
)

__all__ = [
    "AuthHeaderError",
    "Challenge",
    "Credentials",
    "build_challenge",
    "build_challenges",
    "build_credentials",
    "decode_basic",
    "encode_basic",
    "find_challenge",
    "parse_auth_params",
    "parse_challenges",
    "parse_credentials",
]

__version__ = "0.1.2"
