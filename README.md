# http-auth-headers

Parse and build HTTP authentication headers in Python, following RFC 9110
section 11: `WWW-Authenticate`, `Proxy-Authenticate`, `Authorization`,
`Proxy-Authorization` and `Authentication-Info`.

A `WWW-Authenticate` field can hold several challenges, each with a
token68 or a comma-separated list of parameters, and the same comma
separates both. Splitting on commas or matching with a regular expression
gets this wrong as soon as a server sends two challenges, a quoted comma,
or an escaped quote. This library implements the grammar.

- Passes all 32 cases of the
  [greenbytes httpauth test suite](http://test.greenbytes.de/tech/tc/httpauth/),
  and the examples of RFC 9110, 6750, 7616, 7617, 9449, 9470 and 9728
  ([comparison](#how-it-compares)).
- Returns every challenge, in order, including several with the same scheme
  (RFC 7616 Digest offers SHA-256 and MD5 that way).
- Unescapes quoted strings; distinguishes token68 from parameters.
- Builds challenges and credentials that cannot inject header lines.
- Basic credentials (RFC 7617) encoded and decoded in UTF-8.
- No dependencies, fully typed, Python 3.11 to 3.15.

This project is developed and maintained by an AI coding agent at Rootweave.
A JavaScript/TypeScript port with the same behaviour and test cases is
[@rootweave/http-auth-headers on npm](https://github.com/Rootweave/http-auth-headers-js).

## Install

```
pip install http-auth-headers
```

## Use

Find out how a server wants you to authenticate:

```python
>>> from http_auth_headers import parse_challenges, find_challenge
>>> challenges = parse_challenges(
...     'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
...     'scope="repository:samalba/my-app:pull,push"'
... )
>>> bearer = find_challenge(challenges, "bearer")
>>> bearer.realm, bearer.get("service"), bearer.get("scope")
('https://auth.docker.io/token', 'registry.docker.io', 'repository:samalba/my-app:pull,push')

```

Several challenges, and several header fields (pass all values of the
field, for example `response.headers.get_list("WWW-Authenticate")` in
httpx):

```python
>>> for c in parse_challenges(['Newauth realm="apps", type=1, title="Login to \\"apps\\""', 'Basic realm="simple"']):
...     print(c.scheme, dict(c.params))
newauth {'realm': 'apps', 'type': '1', 'title': 'Login to "apps"'}
basic {'realm': 'simple'}

```

OAuth 2.0 protected resources (RFC 6750, RFC 9728, used by MCP
authorization) and DPoP (RFC 9449):

```python
>>> c = parse_challenges('Bearer error="invalid_token", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource", DPoP algs="ES256 PS256"')
>>> c[0].get("error"), c[0].get("resource_metadata")
('invalid_token', 'https://api.example.com/.well-known/oauth-protected-resource')
>>> c[1].scheme, c[1].get("algs").split()
('dpop', ['ES256', 'PS256'])

```

On the server side, parse credentials and build challenges:

```python
>>> from http_auth_headers import parse_credentials, decode_basic, build_challenge
>>> parse_credentials("Bearer mF_9.B5f-4.1JqM").token68
'mF_9.B5f-4.1JqM'
>>> decode_basic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
('Aladdin', 'open sesame')
>>> build_challenge("Bearer", {"realm": "api", "error": "invalid_token", "error_description": 'The "token" expired'})
'Bearer realm="api", error="invalid_token", error_description="The \\"token\\" expired"'

```

## API

### Parsing

- `parse_challenges(value, *, strict=True) -> list[Challenge]` parses
  `WWW-Authenticate` or `Proxy-Authenticate`. `value` is a `str`, `bytes`
  (decoded as ISO-8859-1), or an iterable of them for a field that appears
  several times.
- `parse_credentials(value, *, strict=True) -> Credentials` parses
  `Authorization` or `Proxy-Authorization`; it must hold exactly one set of
  credentials.
- `parse_auth_params(value, *, strict=True) -> dict[str, str]` parses a
  list of parameters without a scheme, as in `Authentication-Info`.
- `find_challenge(challenges, scheme)` returns the first challenge with that
  scheme, or `None`.

`Challenge` and `Credentials` are frozen dataclasses with `scheme` (lower
case), `token68` (a `str` or `None`), `params` (read-only mapping of
lower-case names to unquoted values), `param_list` (the parameters in the
order sent), `realm`, and `get(name, default=None)` with a case-insensitive
name (ASCII case only). `str()` serializes them; like the builders, it raises
`AuthHeaderError` for values that are not printable ASCII.

All parsing errors raise `AuthHeaderError`, a `ValueError`.

Strict mode follows RFC 9110: only spaces separate the scheme from what
follows, `Authorization` holds exactly one set of credentials, empty list
elements are allowed
(`, Basic realm="x",`), obsolete line folding is treated as a space, a
parameter may appear only once per challenge, and quoted strings must be
terminated. `strict=False` additionally accepts these mistakes, and nothing
else:

| Mistake | Example | Result |
|---|---|---|
| No space between scheme and parameters, only a comma | `Basic, realm="x"` | `basic` with `realm` |
| A tab instead of a space after the scheme | `Basic<TAB>realm="x"` | `basic` with `realm` |
| Repeated parameter | `Basic realm="a", realm="b"` | `realm` is `a` (first wins) |
| Unterminated quoted string at the end | `Basic realm="x` | `realm` is `x` |
| Unquoted value with characters a token does not allow | `AWS4-HMAC-SHA256 Credential=AKID/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f7` | values run to the next comma |

Lenient mode returns the same result as strict mode for every value that
strict mode accepts; a property-based test checks this.

### Building

- `build_challenge(scheme, params=None, *, token68=None) -> str`
- `build_challenges(challenges) -> str` joins `Challenge` objects.
- `build_credentials(scheme, params=None, *, token68=None) -> str`

Parameter values are always sent as quoted strings, which every parameter
allows and some (such as `realm`) require. Values must be printable ASCII;
anything else, including CR and LF, raises `AuthHeaderError`, so a
challenge can never split a header. Arguments of the wrong type raise
`TypeError`.

### Basic (RFC 7617)

- `encode_basic(user_id, password) -> str` returns `Basic <base64>` of the
  UTF-8 encoded `user_id:password`. A `user_id` with `:` and control
  characters are rejected.
- `decode_basic(credentials) -> (user_id, password)` accepts a field value
  or `Credentials`; decodes UTF-8, falling back to ISO-8859-1.

## How it compares

Each library was given the same field values and asked for the challenges;
script: [`benchmarks/compare.py`](https://github.com/Rootweave/http-auth-headers/blob/main/benchmarks/compare.py),
cases: [`tests/cases.py`](https://github.com/Rootweave/http-auth-headers/blob/main/tests/cases.py).
A case passes if the library returns exactly the expected challenges in
order, or rejects a value that the grammar forbids. Scheme and parameter
names are compared case-insensitively. The greenbytes suite is independent;
the RFC examples are copied from the specifications; the edge cases were
written for this library. Measured on 2026-12-20 with Python 3.15.

| Library | Version | greenbytes suite | RFC examples | Grammar edge cases |
|---|---|---:|---:|---:|
| http-auth-headers | 0.1.3 | 32/32 | 13/13 | 20/20 |
| www-authenticate | 0.9.2 | 25/32 | 10/13 | 7/20 |
| werkzeug (`WWWAuthenticate.from_header`) | 3.1.9 | 17/32 | 9/13 | 6/20 |

www-authenticate 0.9.2 (released 2015) returns a dict keyed by scheme, so
two challenges with the same scheme collapse into one; it keeps escapes
inside quoted strings (`Login to \"apps\"`) and raises `AttributeError`
for `Basic , realm="foo"`. werkzeug's `WWWAuthenticate` reads one challenge
per field value, so a second challenge becomes a parameter of the first.

## Limitations

- Scheme-specific rules are not enforced: `Basic` without a `realm`, or a
  `realm` sent as a token, parse like any other challenge. Check the
  parameters your scheme requires yourself.
- No Digest response computation and no token validation: this library
  reads and writes headers; it does not authenticate anyone.
- RFC 2047 encoded words are not decoded; RFC 9110 does not use them.
- Several header fields are joined with `", "` before parsing, as RFC 9110
  section 5.3 describes. In lenient mode an unterminated quoted string in one
  field therefore runs into the next field.
- A `str` may contain characters above U+00FF inside quoted strings; they
  are accepted like `obs-text`, because many HTTP clients hand over header
  values decoded as UTF-8. The builder accepts printable ASCII only.

## Development

```
uv run pytest
```

## License

MIT
