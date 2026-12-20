"""Building HTTP authentication header field values."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable, Mapping

from ._parse import AuthHeaderError, Challenge, Credentials, parse_credentials

__all__ = ["build_challenge", "build_challenges", "build_credentials", "decode_basic", "encode_basic"]

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN68_RE = re.compile(r"[A-Za-z0-9\-._~+/]+=*")


def _build(scheme: str, params: Mapping[str, str] | None, token68: str | None) -> str:
    if not isinstance(scheme, str):
        raise TypeError(f"scheme must be a str, not {type(scheme).__name__}")
    if not _TOKEN_RE.fullmatch(scheme):
        raise AuthHeaderError(f"scheme must be a token, not {scheme!r}")
    if token68 is not None:
        if params:
            raise AuthHeaderError("a challenge or credentials carry either a token68 or parameters, not both")
        if not isinstance(token68, str) or not _TOKEN68_RE.fullmatch(token68):
            raise AuthHeaderError(f"invalid token68 {token68!r}")
        return f"{scheme} {token68}"
    parts = []
    seen: set[str] = set()
    for name, value in (params or {}).items():
        if not isinstance(name, str):
            raise TypeError(f"parameter names must be str, not {type(name).__name__}")
        if not _TOKEN_RE.fullmatch(name):
            raise AuthHeaderError(f"parameter name must be a token, not {name!r}")
        if name.lower() in seen:
            raise AuthHeaderError(f"parameter {name!r} appears more than once")
        seen.add(name.lower())
        if not isinstance(value, str):
            raise TypeError(f"value of {name!r} must be a str, not {type(value).__name__}")
        for char in value:
            if not (char == "\t" or " " <= char <= "~"):
                raise AuthHeaderError(f"value of {name!r} contains {char!r}; only printable ASCII is allowed")
        quoted = value.replace("\\", "\\\\").replace('"', '\\"')
        parts.append(f'{name}="{quoted}"')
    if not parts:
        return scheme
    return f"{scheme} " + ", ".join(parts)


def build_challenge(scheme: str, params: Mapping[str, str] | None = None, *, token68: str | None = None) -> str:
    """Build one challenge for a WWW-Authenticate or Proxy-Authenticate field.

    >>> build_challenge("Bearer", {"realm": "api", "error": "invalid_token"})
    'Bearer realm="api", error="invalid_token"'

    Every parameter value is sent as a quoted string, which RFC 9110 allows
    for all parameters and requires for some (such as ``realm``). Values
    must be printable ASCII; anything else, including CR and LF, raises
    :class:`AuthHeaderError`, so the result can never split a header.
    """
    return _build(scheme, params, token68)


def build_challenges(challenges: Iterable[Challenge]) -> str:
    """Join challenges into one WWW-Authenticate field value."""
    return ", ".join(str(challenge) for challenge in challenges)


def build_credentials(scheme: str, params: Mapping[str, str] | None = None, *, token68: str | None = None) -> str:
    """Build an Authorization or Proxy-Authorization field value.

    >>> build_credentials("Negotiate", token68="abc=")
    'Negotiate abc='

    The same rules as for :func:`build_challenge` apply.
    """
    return _build(scheme, params, token68)


def encode_basic(user_id: str, password: str) -> str:
    """Build Basic credentials (RFC 7617), encoding as UTF-8.

    >>> encode_basic("Aladdin", "open sesame")
    'Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=='

    A ``user_id`` containing ``":"`` or any control character raises
    :class:`AuthHeaderError`, as RFC 7617 forbids them.
    """
    if not isinstance(user_id, str) or not isinstance(password, str):
        raise TypeError("user_id and password must be str")
    if ":" in user_id:
        raise AuthHeaderError("a Basic user-id must not contain ':'")
    for label, text in (("user_id", user_id), ("password", password)):
        if any(char < " " or "\x7f" <= char <= "\x9f" for char in text):
            raise AuthHeaderError(f"{label} contains a control character")
    try:
        data = f"{user_id}:{password}".encode()
    except UnicodeEncodeError as exc:
        raise AuthHeaderError("user_id or password is not valid Unicode text") from exc
    return "Basic " + base64.b64encode(data).decode("ascii")


def decode_basic(credentials: str | bytes | Credentials) -> tuple[str, str]:
    """Return ``(user_id, password)`` from Basic credentials (RFC 7617).

    ``credentials`` is an Authorization field value or parsed
    :class:`Credentials`. The decoded bytes are read as UTF-8, falling back
    to ISO-8859-1 for clients that still send that. Raises
    :class:`AuthHeaderError` for other schemes, invalid base64, a missing
    ``":"`` or control characters.

    >>> decode_basic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
    ('Aladdin', 'open sesame')
    """
    if not isinstance(credentials, Credentials):
        credentials = parse_credentials(credentials)
    if credentials.scheme != "basic":
        raise AuthHeaderError(f"expected Basic credentials, got {credentials.scheme!r}")
    if credentials.token68 is None:
        raise AuthHeaderError("Basic credentials need a token68")
    try:
        data = base64.b64decode(credentials.token68, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AuthHeaderError("Basic credentials are not valid base64") from exc
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("iso-8859-1")
    user_id, colon, password = text.partition(":")
    if not colon:
        raise AuthHeaderError("Basic credentials lack the ':' between user-id and password")
    if any(char < " " or "\x7f" <= char <= "\x9f" for char in text):
        raise AuthHeaderError("Basic credentials contain a control character")
    return user_id, password
