# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.1.0 - 2026-12-20

First release.

- `parse_challenges()`, `parse_credentials()`, `parse_auth_params()`,
  `find_challenge()`: RFC 9110 section 11 parsing, strict by default, with a
  documented lenient mode.
- `build_challenge()`, `build_challenges()`, `build_credentials()`.
- `encode_basic()`, `decode_basic()` (RFC 7617).
- Passes all 32 cases of the greenbytes httpauth test suite.
