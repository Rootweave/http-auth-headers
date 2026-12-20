# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.1.3 - 2026-12-20

From a review of the JavaScript port, applied here too:

- `Challenge.get()` and `find_challenge()` folded non-ASCII characters (the
  Kelvin sign matched `k`); case-insensitivity is now ASCII-only, as in
  RFC 9110.
- Builders and `encode_basic()` raise `TypeError` for arguments of the wrong
  type; a non-str scheme used to raise `AuthHeaderError`.
- Documented that `str(challenge)` raises for non-ASCII values.

## 0.1.2 - 2026-12-20

Fixes from an independent review:

- Lenient mode raised an error for an unterminated quoted string ending in a
  backslash (`Basic realm="x\`); the backslash is now kept.
- Strict mode accepted a tab between the scheme and its parameters; RFC 9110
  allows only spaces there. Lenient mode still accepts the tab.
- `parse_credentials()` accepted list commas around the credentials
  (`, Basic abc,`) in strict mode; Authorization holds a single value.

## 0.1.1 - 2026-12-20

First published release. Same code as 0.1.0, with a docstring example
changed: the release service's secret scanner took the RFC 6750 sample
access token in it for a real credential, so 0.1.0 was never published.

## 0.1.0 - 2026-12-20 (not published)

First release.

- `parse_challenges()`, `parse_credentials()`, `parse_auth_params()`,
  `find_challenge()`: RFC 9110 section 11 parsing, strict by default, with a
  documented lenient mode.
- `build_challenge()`, `build_challenges()`, `build_credentials()`.
- `encode_basic()`, `decode_basic()` (RFC 7617).
- Passes all 32 cases of the greenbytes httpauth test suite.
