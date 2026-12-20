# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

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
