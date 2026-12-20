"""Test cases: WWW-Authenticate values and the challenges they contain.

GREENBYTES holds every case of Julian Reschke's test suite
(http://test.greenbytes.de/tech/tc/httpauth/), with the "extracted raw data"
it lists, post-processed (scheme and parameter names in lower case, quoted
strings unquoted). RFC holds the examples from the specifications that
define authentication schemes, plus real-world forms (Docker registry
token auth). EDGE holds grammar edge cases.

Each case: (id, field values, expected) where expected is None for a value
that strict parsing must reject, or a list of (scheme, token68, params).
LENIENT maps ids to what lenient parsing returns where it differs.
"""

from __future__ import annotations

Expected = list[tuple[str, "str | None", list[tuple[str, str]]]] | None

GREENBYTES: list[tuple[str, list[str], Expected]] = [
    ("simplebasic", ['Basic realm="foo"'], [("basic", None, [("realm", "foo")])]),
    ("simplebasiclf", ['Basic\r\n realm="foo"'], [("basic", None, [("realm", "foo")])]),
    ("simplebasicucase", ['BASIC REALM="foo"'], [("basic", None, [("realm", "foo")])]),
    # Valid for the generic grammar; RFC 7617 asks for a quoted realm.
    ("simplebasictok", ["Basic realm=foo"], [("basic", None, [("realm", "foo")])]),
    ("simplebasictokbs", ["Basic realm=\\f\\o\\o"], None),
    ("simplebasicsq", ["Basic realm='foo'"], [("basic", None, [("realm", "'foo'")])]),
    ("simplebasicpct", ['Basic realm="foo%20bar"'], [("basic", None, [("realm", "foo%20bar")])]),
    ("simplebasiccomma", ['Basic , realm="foo"'], [("basic", None, [("realm", "foo")])]),
    ("simplebasiccomma2", ['Basic, realm="foo"'], None),
    ("simplebasicnorealm", ["Basic"], [("basic", None, [])]),
    ("simplebasic2realms", ['Basic realm="foo", realm="bar"'], None),
    ("simplebasicwsrealm", ['Basic realm = "foo"'], [("basic", None, [("realm", "foo")])]),
    ("simplebasicrealmsqc", ['Basic realm="\\f\\o\\o"'], [("basic", None, [("realm", "foo")])]),
    ("simplebasicrealmsqc2", ['Basic realm="\\"foo\\""'], [("basic", None, [("realm", '"foo"')])]),
    (
        "simplebasicnewparam1",
        ['Basic realm="foo", bar="xyz",, a=b,,,c=d'],
        [("basic", None, [("realm", "foo"), ("bar", "xyz"), ("a", "b"), ("c", "d")])],
    ),
    ("simplebasicnewparam2", ['Basic bar="xyz", realm="foo"'], [("basic", None, [("bar", "xyz"), ("realm", "foo")])]),
    ("simplebasicrealmiso88591", ['Basic realm="foo-ä"'], [("basic", None, [("realm", "foo-ä")])]),
    ("simplebasicrealmutf8", ['Basic realm="foo-Ã¤"'], [("basic", None, [("realm", "foo-Ã¤")])]),
    (
        "simplebasicrealmrfc2047",
        ['Basic realm="=?ISO-8859-1?Q?foo-=E4?="'],
        [("basic", None, [("realm", "=?ISO-8859-1?Q?foo-=E4?=")])],
    ),
    (
        "multibasicunknown",
        ['Basic realm="basic", Newauth realm="newauth"'],
        [("basic", None, [("realm", "basic")]), ("newauth", None, [("realm", "newauth")])],
    ),
    (
        "multibasicunknownnoparam",
        ['Basic realm="basic", Newauth'],
        [("basic", None, [("realm", "basic")]), ("newauth", None, [])],
    ),
    (
        "multibasicunknown2",
        ['Newauth realm="newauth", Basic realm="basic"'],
        [("newauth", None, [("realm", "newauth")]), ("basic", None, [("realm", "basic")])],
    ),
    (
        "multibasicunknown2np",
        ['Newauth, Basic realm="basic"'],
        [("newauth", None, []), ("basic", None, [("realm", "basic")])],
    ),
    (
        "multibasicunknown2mf",
        ['Newauth realm="newauth"', 'Basic realm="basic"'],
        [("newauth", None, [("realm", "newauth")]), ("basic", None, [("realm", "basic")])],
    ),
    ("multibasicempty", [',Basic realm="basic"'], [("basic", None, [("realm", "basic")])]),
    (
        "multibasicqs",
        ['Newauth realm="apps", type=1, title="Login to \\"apps\\"", Basic realm="simple" '],
        [
            ("newauth", None, [("realm", "apps"), ("type", "1"), ("title", 'Login to "apps"')]),
            ("basic", None, [("realm", "simple")]),
        ],
    ),
    (
        "multidisgscheme",
        ['Newauth realm="Newauth Realm", basic=foo, Basic realm="Basic Realm" '],
        [
            ("newauth", None, [("realm", "Newauth Realm"), ("basic", "foo")]),
            ("basic", None, [("realm", "Basic Realm")]),
        ],
    ),
    ("unknown", ['Newauth param="value"'], [("newauth", None, [("param", "value")])]),
    ("parametersnotrequired", ["A, B"], [("a", None, []), ("b", None, [])]),
    (
        "disguisedrealm",
        ['Basic foo="realm=nottherealm", realm="basic"'],
        [("basic", None, [("foo", "realm=nottherealm"), ("realm", "basic")])],
    ),
    (
        "disguisedrealm2",
        ['Basic nottherealm="nottherealm", realm="basic"'],
        [("basic", None, [("nottherealm", "nottherealm"), ("realm", "basic")])],
    ),
    ("missingquote", ['Basic realm="basic'], None),
]

DIGEST_SHA256 = (
    'Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=SHA-256, '
    'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
)
DIGEST_MD5 = (
    'Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=MD5, '
    'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
)
DIGEST_PARAMS = [
    ("realm", "http-auth@example.org"),
    ("qop", "auth, auth-int"),
    ("algorithm", "SHA-256"),
    ("nonce", "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"),
    ("opaque", "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"),
]

RFC: list[tuple[str, list[str], Expected]] = [
    (
        "rfc9110-11.6.1",
        ['Basic realm="simple", Newauth realm="apps", type=1, title="Login to \\"apps\\""'],
        [
            ("basic", None, [("realm", "simple")]),
            ("newauth", None, [("realm", "apps"), ("type", "1"), ("title", 'Login to "apps"')]),
        ],
    ),
    ("rfc6750-3-a", ['Bearer realm="example"'], [("bearer", None, [("realm", "example")])]),
    (
        "rfc6750-3-b",
        ['Bearer realm="example", error="invalid_token", error_description="The access token expired"'],
        [
            (
                "bearer",
                None,
                [("realm", "example"), ("error", "invalid_token"), ("error_description", "The access token expired")],
            )
        ],
    ),
    ("rfc7617-2", ['Basic realm="WallyWorld"'], [("basic", None, [("realm", "WallyWorld")])]),
    (
        "rfc7617-2.1",
        ['Basic realm="foo", charset="UTF-8"'],
        [("basic", None, [("realm", "foo"), ("charset", "UTF-8")])],
    ),
    (
        "rfc7616-3.9.1",
        [DIGEST_SHA256, DIGEST_MD5],
        [
            ("digest", None, DIGEST_PARAMS),
            ("digest", None, [(k, "MD5" if k == "algorithm" else v) for k, v in DIGEST_PARAMS]),
        ],
    ),
    (
        "rfc7616-3.9.1-one-field",
        [DIGEST_SHA256 + ", " + DIGEST_MD5],
        [
            ("digest", None, DIGEST_PARAMS),
            ("digest", None, [(k, "MD5" if k == "algorithm" else v) for k, v in DIGEST_PARAMS]),
        ],
    ),
    ("rfc9449-7.1", ['DPoP algs="ES256 PS256"'], [("dpop", None, [("algs", "ES256 PS256")])]),
    (
        "rfc9449-8",
        ['DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"'],
        [
            (
                "dpop",
                None,
                [("error", "use_dpop_nonce"), ("error_description", "Resource server requires nonce in DPoP proof")],
            )
        ],
    ),
    (
        "rfc9728-5.1",
        ['Bearer resource_metadata="https://resource.example.com/.well-known/oauth-protected-resource"'],
        [
            (
                "bearer",
                None,
                [("resource_metadata", "https://resource.example.com/.well-known/oauth-protected-resource")],
            )
        ],
    ),
    (
        "rfc9470-3",
        [
            'Bearer error="insufficient_user_authentication", '
            'error_description="A different authentication level is required", acr_values="myACR"'
        ],
        [
            (
                "bearer",
                None,
                [
                    ("error", "insufficient_user_authentication"),
                    ("error_description", "A different authentication level is required"),
                    ("acr_values", "myACR"),
                ],
            )
        ],
    ),
    (
        "docker-registry",
        [
            'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:samalba/my-app:pull,push"'
        ],
        [
            (
                "bearer",
                None,
                [
                    ("realm", "https://auth.docker.io/token"),
                    ("service", "registry.docker.io"),
                    ("scope", "repository:samalba/my-app:pull,push"),
                ],
            )
        ],
    ),
    ("negotiate-bare", ["Negotiate"], [("negotiate", None, [])]),
]

# Grammar edge cases: list syntax, token68 versus auth-param, invalid input.
EDGE: list[tuple[str, list[str], Expected]] = [
    (
        "token68-then-challenge",
        ['Negotiate oYH1MIHyoAMKAQ==, Basic realm="x"'],
        [("negotiate", "oYH1MIHyoAMKAQ==", []), ("basic", None, [("realm", "x")])],
    ),
    ("token68-bare-word", ["Basic realm"], [("basic", "realm", [])]),
    ("token68-trailing-equals", ["Basic realm="], [("basic", "realm=", [])]),
    ("empty", [""], []),
    ("only-commas", [" , ,, "], []),
    ("trailing-commas", ['Basic realm="x",, ,'], [("basic", None, [("realm", "x")])]),
    # RFC 9110 allows only SP after the scheme; BWS around "=" may be tabs.
    ("tabs", ['Basic\trealm\t=\t"x"\t'], None),
    ("tabs-in-bws", ['Basic realm\t=\t"x"\t'], [("basic", None, [("realm", "x")])]),
    ("quoted-comma-and-equals", ['A b="1, c=2", d=3'], [("a", None, [("b", "1, c=2"), ("d", "3")])]),
    ("bad-start", ["=Basic"], None),
    ("bad-scheme-char", ['Basic(1) realm="x"'], None),
    ("value-then-junk", ['Basic realm="a" "b"'], None),
    # Grammatically a token68 "realm=" followed by a challenge "x".
    ("token68-then-bare-scheme", ["Basic realm=, x"], [("basic", "realm=", []), ("x", None, [])]),
    ("param-without-value", ['Basic a="b", realm=, x'], None),
    ("equals-only", ["Basic =x"], None),
    ("double-equals", ["A b==c"], None),
    ("control-in-quoted", ['Basic realm="a\x00b"'], None),
    ("newline-in-quoted", ['Basic realm="a\nb"'], None),
    ("token68-then-junk", ["Negotiate abc== def"], None),
    ("duplicate-case-insensitive", ['Basic realm="a", REALM="b"'], None),
]

# Lenient parsing, where it differs from strict parsing.
LENIENT: dict[str, Expected] = {
    "simplebasiccomma2": [("basic", None, [("realm", "foo")])],
    "simplebasic2realms": [("basic", None, [("realm", "foo")])],
    "missingquote": [("basic", None, [("realm", "basic")])],
    "simplebasictokbs": [("basic", None, [("realm", "\\f\\o\\o")])],
    "duplicate-case-insensitive": [("basic", None, [("realm", "a")])],
    "tabs": [("basic", None, [("realm", "x")])],
}

AWS_SIGV4 = (
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
    "SignedHeaders=content-type;host;x-amz-date, "
    "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
)
