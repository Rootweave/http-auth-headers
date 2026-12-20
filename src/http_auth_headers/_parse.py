"""Parsing of HTTP authentication header fields (RFC 9110 section 11)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

__all__ = [
    "AuthHeaderError",
    "Challenge",
    "Credentials",
    "find_challenge",
    "parse_auth_params",
    "parse_challenges",
    "parse_credentials",
]


class AuthHeaderError(ValueError):
    """Raised when a header field value cannot be parsed or built."""


_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# RFC 9110 section 11.2: token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
_TOKEN68_RE = re.compile(r"[A-Za-z0-9\-._~+/]+=*")
_OWS_RE = re.compile(r"[ \t]*")
# RFC 9110 section 11: auth-scheme [ 1*SP ( token68 / #auth-param ) ].
_SP_RE = re.compile(r" +")
_SP_OR_TAB_RE = re.compile(r"[ \t]+")
# Obsolete line folding (RFC 9112 section 5.2): replaced with a space.
_OBS_FOLD_RE = re.compile(r"\r?\n[ \t]+")


@dataclass(frozen=True, repr=False)
class _AuthItem:
    scheme: str
    token68: str | None = None
    params: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}), hash=False)
    param_list: tuple[tuple[str, str], ...] = ()

    def __repr__(self) -> str:
        if self.token68 is not None:
            return f"{type(self).__name__}(scheme={self.scheme!r}, token68={self.token68!r})"
        return f"{type(self).__name__}(scheme={self.scheme!r}, params={dict(self.params)!r})"

    def get(self, name: str, default: str | None = None) -> str | None:
        """The value of a parameter; ``name`` is case-insensitive (ASCII case only)."""
        if not name.isascii():
            return default
        return self.params.get(name.lower(), default)

    @property
    def realm(self) -> str | None:
        """The ``realm`` parameter, if present."""
        return self.params.get("realm")


class Challenge(_AuthItem):
    """One challenge from a WWW-Authenticate or Proxy-Authenticate field.

    ``scheme`` is the authentication scheme in lower case (``"basic"``,
    ``"bearer"``, ``"digest"``, ...). A challenge carries either a
    ``token68`` or parameters, never both. ``params`` maps lower-case
    parameter names to their values, with quoted strings unquoted;
    ``param_list`` keeps the parameters in the order they were sent.

    ``str(challenge)`` serializes it, quoting every parameter value; like
    :func:`build_challenge`, it raises :class:`AuthHeaderError` for values
    that are not printable ASCII.
    """

    def __str__(self) -> str:
        from ._build import build_challenge

        return build_challenge(self.scheme, self.params, token68=self.token68)


class Credentials(_AuthItem):
    """The credentials from an Authorization or Proxy-Authorization field.

    Same structure as :class:`Challenge`. ``str(credentials)`` serializes
    them.
    """

    def __str__(self) -> str:
        from ._build import build_credentials

        return build_credentials(self.scheme, self.params, token68=self.token68)


def _as_text(value: str | bytes | Iterable[str | bytes]) -> str:
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("iso-8859-1")
    elif isinstance(value, Iterable):
        # Several header fields with the same name combine into one list.
        text = ", ".join(_as_text(item) for item in value)
    else:
        raise TypeError(f"expected str, bytes or an iterable of them, not {type(value).__name__}")
    return _OBS_FOLD_RE.sub(" ", text)


def parse_challenges(value: str | bytes | Iterable[str | bytes], *, strict: bool = True) -> list[Challenge]:
    """Parse WWW-Authenticate or Proxy-Authenticate field values into challenges.

    ``value`` is one field value, or an iterable of the values of all fields
    of that name in a response (they form one list). Bytes are decoded as
    ISO-8859-1.

    In strict mode (the default) the value must match the grammar of
    RFC 9110 section 11; otherwise :class:`AuthHeaderError` is raised. Empty
    list elements (``", , Basic realm=x"``) are allowed, as RFC 9110 asks.

    With ``strict=False`` the parser also accepts these mistakes, and
    nothing else: parameters separated from the scheme by a comma but no
    space (``Basic, realm="x"``); a tab instead of a space after the scheme; repeated parameters in a challenge (the
    first one wins); an unterminated quoted string at the end of the value;
    and unquoted parameter values with characters a token does not allow,
    which then run to the next comma (as in AWS Signature Version 4:
    ``Credential=AKID/20150830/us-east-1/iam/aws4_request``).
    """
    text = _as_text(value)
    parser = _Parser(text, strict)
    items = parser.items()
    return [Challenge(*item) for item in items]


def parse_credentials(value: str | bytes, *, strict: bool = True) -> Credentials:
    """Parse an Authorization or Proxy-Authorization field value.

    The value must contain exactly one set of credentials, such as
    ``"Bearer abc.def"`` or ``'Digest username="Mufasa", ...'``; in strict
    mode, without list commas around it. ``strict`` works as in
    :func:`parse_challenges`.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"expected str or bytes, not {type(value).__name__}")
    parser = _Parser(_as_text(value), strict)
    if strict:
        # credentials is a single value, not a list (RFC 9110 section 11.6.2).
        parser.skip_ows()
        scheme = parser.token()
        if scheme is None:
            raise parser.error("expected an authentication scheme")
        item = parser.item_body(scheme.lower())
        parser.skip_ows()
        if not parser.at_end():
            raise parser.error("expected one set of credentials")
        return Credentials(*item)
    items = parser.items()
    if len(items) != 1:
        raise AuthHeaderError(f"expected one set of credentials, found {len(items)}")
    return Credentials(*items[0])


def parse_auth_params(value: str | bytes, *, strict: bool = True) -> dict[str, str]:
    """Parse a list of auth-params without a scheme, as in Authentication-Info
    and Proxy-Authentication-Info (RFC 9110 section 11.6.3).

    Returns a dict of lower-case names to unquoted values.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"expected str or bytes, not {type(value).__name__}")
    parser = _Parser(_as_text(value), strict)
    params, _ = parser.param_list()
    parser.skip_ows()
    if not parser.at_end():
        raise parser.error("expected an auth-param")
    return params


def find_challenge(challenges: Iterable[Challenge], scheme: str) -> Challenge | None:
    """Return the first challenge with the given scheme (ASCII case-insensitive), or None."""
    if not scheme.isascii():
        return None
    scheme = scheme.lower()
    for challenge in challenges:
        if challenge.scheme == scheme:
            return challenge
    return None


_Item = tuple[str, "str | None", "MappingProxyType[str, str]", "tuple[tuple[str, str], ...]"]


class _Parser:
    def __init__(self, text: str, strict: bool) -> None:
        self.text = text
        self.pos = 0
        self.strict = strict

    def error(self, message: str) -> AuthHeaderError:
        return AuthHeaderError(f"{message} at position {self.pos} in {self.text!r}")

    def at_end(self) -> bool:
        return self.pos >= len(self.text)

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def skip_ows(self) -> None:
        self.pos = _OWS_RE.match(self.text, self.pos).end()  # type: ignore[union-attr]

    def token(self) -> str | None:
        match = _TOKEN_RE.match(self.text, self.pos)
        if match is None:
            return None
        self.pos = match.end()
        return match.group()

    def items(self) -> list[_Item]:
        """#challenge: a comma-separated list, empty elements allowed."""
        items: list[_Item] = []
        while True:
            self.skip_ows()
            if self.at_end():
                return items
            if self.peek() == ",":
                self.pos += 1
                continue
            scheme = self.token()
            if scheme is None:
                raise self.error("expected an authentication scheme")
            items.append(self.item_body(scheme.lower()))
            self.skip_ows()
            if not self.at_end() and self.peek() != ",":  # pragma: no cover - item_body stops at ',' or the end
                raise self.error("expected ','")

    def item_body(self, scheme: str) -> _Item:
        """What follows the scheme: [ 1*SP ( token68 / #auth-param ) ]."""
        empty: _Item = (scheme, None, MappingProxyType({}), ())
        space = (_SP_RE if self.strict else _SP_OR_TAB_RE).match(self.text, self.pos)
        if space is None:
            if self.at_end() or self.peek() == ",":
                if not self.strict and self.peek() == "," and self.param_follows_comma():
                    # "Basic, realm=x": treat the parameters as this challenge's.
                    params, param_list = self.param_list()
                    return (scheme, None, MappingProxyType(params), param_list)
                return empty
            raise self.error("expected a space or ',' after the scheme")
        self.pos = space.end()
        if self.at_end():
            return empty
        if self.peek() != "," and not self.param_starts_here():
            token68 = _TOKEN68_RE.match(self.text, self.pos)
            if token68 is None:
                raise self.error("expected a token68 or auth-param")
            self.pos = token68.end()
            self.skip_ows()
            if not self.at_end() and self.peek() != ",":
                raise self.error("expected ',' after token68")
            return (scheme, token68.group(), MappingProxyType({}), ())
        params, param_list = self.param_list()
        return (scheme, None, MappingProxyType(params), param_list)

    def param_starts_here(self, pos: int | None = None) -> bool:
        """Lookahead: token BWS "=" BWS ( token / quoted-string )."""
        text = self.text
        match = _TOKEN_RE.match(text, self.pos if pos is None else pos)
        if match is None:
            return False
        after = _OWS_RE.match(text, match.end()).end()  # type: ignore[union-attr]
        if after >= len(text) or text[after] != "=":
            return False
        after = _OWS_RE.match(text, after + 1).end()  # type: ignore[union-attr]
        if after >= len(text):
            return False
        if text[after] == '"' or _TOKEN_RE.match(text, after) is not None:
            return True
        # Lenient mode also takes unquoted values with non-token characters.
        # A value never starts with "=": "abc==" is a token68 with padding.
        return not self.strict and text[after] not in ",="

    def param_follows_comma(self) -> bool:
        """Lookahead past commas and whitespace for an auth-param."""
        pos = self.pos
        text = self.text
        while pos < len(text) and text[pos] in ", \t":
            pos += 1
        return self.param_starts_here(pos)

    def param_list(self) -> tuple[dict[str, str], tuple[tuple[str, str], ...]]:
        """#auth-param, ending before a list element that is not an auth-param.

        Starts at an auth-param or at a ',' (empty list elements are skipped).
        A following challenge is left in place, starting at its ','.
        """
        params: dict[str, str] = {}
        ordered: list[tuple[str, str]] = []
        text = self.text
        while True:
            save = self.pos
            while self.pos < len(text) and text[self.pos] in ", \t":
                self.pos += 1
            if self.at_end():
                break
            if not self.param_starts_here():
                # The next element is a new challenge: leave the ',' to items().
                self.pos = save
                break
            name, value = self.param()
            if name not in params:
                params[name] = value
                ordered.append((name, value))
            elif self.strict:
                raise self.error(f"parameter {name!r} appears more than once")
            self.skip_ows()
            if self.at_end():
                break
            if self.peek() != ",":
                raise self.error("expected ','")
        return params, tuple(ordered)

    def param(self) -> tuple[str, str]:
        name = self.token()
        assert name is not None  # checked by param_starts_here
        self.skip_ows()
        self.pos += 1  # "="
        self.skip_ows()
        if self.peek() == '"':
            return name.lower(), self.quoted_string()
        if not self.strict:
            end = self.text.find(",", self.pos)
            end = len(self.text) if end == -1 else end
            value = self.text[self.pos : end].rstrip(" \t")
            if any(char < " " and char != "\t" or char == "\x7f" for char in value):
                raise self.error("control character in parameter value")
            self.pos += len(value)
            return name.lower(), value
        token = self.token()
        assert token is not None  # checked by param_starts_here
        return name.lower(), token

    def quoted_string(self) -> str:
        # RFC 9110 section 5.6.4. Characters above U+00FF are accepted like
        # obs-text, because callers often pass values already decoded.
        start = self.pos
        self.pos += 1
        out: list[str] = []
        text = self.text
        while self.pos < len(text):
            char = text[self.pos]
            if char == '"':
                self.pos += 1
                return "".join(out)
            if char == "\\":
                if self.pos + 1 >= len(text):
                    if self.strict:
                        break
                    # Lenient: a lone backslash at the very end is kept.
                    self.pos += 1
                    return "".join(out) + "\\"
                char = text[self.pos + 1]
                if not _is_qtext_char(char) and char not in '"\\':
                    self.pos += 1
                    raise self.error("invalid character in quoted-pair")
                out.append(char)
                self.pos += 2
                continue
            if not _is_qtext_char(char):
                raise self.error("invalid character in quoted string")
            out.append(char)
            self.pos += 1
        if not self.strict:
            return "".join(out)
        self.pos = start
        raise self.error("unterminated quoted string")


def _is_qtext_char(char: str) -> bool:
    return char == "\t" or (" " <= char <= "~" and char not in '"\\') or char >= "\x80"
