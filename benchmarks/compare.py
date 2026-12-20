"""Score WWW-Authenticate parsers against the test cases in tests/cases.py.

Run from the repository root:

    uv run --with www-authenticate==0.9.2 --with werkzeug python benchmarks/compare.py [-v]

A library passes a case if it returns exactly the expected challenges, in
order: scheme and parameter names compared case-insensitively, values
exactly (quoted strings unquoted). For a value that must be rejected, it
passes if it raises or returns no challenges. Libraries are given the
field values joined with ", ".
"""

from __future__ import annotations

import pathlib
import sys
import warnings
from collections.abc import Callable
from importlib import metadata

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "tests"))
from cases import EDGE, GREENBYTES, RFC  # noqa: E402

Result = list[tuple[str, "str | None", list[tuple[str, str]]]]


def ours(value: str) -> Result:
    from http_auth_headers import parse_challenges

    return [(c.scheme, c.token68, list(c.param_list)) for c in parse_challenges(value)]


def www_authenticate(value: str) -> Result:
    import www_authenticate

    out: Result = []
    for scheme, data in www_authenticate.parse(value).items():
        if data is None:
            out.append((scheme.lower(), None, []))
        elif isinstance(data, str):
            out.append((scheme.lower(), data, []))
        else:
            out.append((scheme.lower(), None, [(k.lower(), v) for k, v in data.items()]))
    return out


def werkzeug(value: str) -> Result:
    from werkzeug.datastructures import WWWAuthenticate

    parsed = WWWAuthenticate.from_header(value)
    if parsed is None:
        return []
    return [(parsed.type.lower(), parsed.token, [(k.lower(), v) for k, v in parsed.parameters.items()])]


PARSERS: dict[str, tuple[str, Callable[[str], Result]]] = {
    "http-auth-headers": ("http-auth-headers", ours),
    "www-authenticate": ("www-authenticate", www_authenticate),
    "werkzeug (WWWAuthenticate.from_header)": ("werkzeug", werkzeug),
}


def main() -> None:
    warnings.simplefilter("ignore")
    verbose = "-v" in sys.argv
    suites = {"greenbytes httpauth suite": GREENBYTES, "RFC examples": RFC, "grammar edge cases": EDGE}
    print("| Library | Version | " + " | ".join(suites) + " |")
    print("|---|---|" + "---:|" * len(suites))
    for label, (dist, func) in PARSERS.items():
        try:
            version = metadata.version(dist)
        except metadata.PackageNotFoundError:
            print(f"| {label} | not installed |")
            continue
        scores = []
        failures = []
        for cases in suites.values():
            passed = 0
            for case_id, fields, expected in cases:
                value = ", ".join(fields)
                try:
                    got: Result | str = func(value)
                except Exception as exc:  # noqa: BLE001 - any exception means "rejected"
                    got = f"<{type(exc).__name__}>"
                if expected is None:
                    ok = isinstance(got, str) or got == []
                else:
                    ok = got == expected
                passed += ok
                if not ok:
                    failures.append((case_id, expected, got))
            scores.append(f"{passed}/{len(cases)}")
        print(f"| {label} | {version} | " + " | ".join(scores) + " |")
        if verbose:
            for case_id, expected, got in failures:
                print(f"|   {case_id} | expected {expected!r} | got {got!r} |")


if __name__ == "__main__":
    main()
