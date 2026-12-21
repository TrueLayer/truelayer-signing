# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

- Fix `verify`, `extract_jws_header` and `verify_with_jwks` raising `TypeError` or `AttributeError`
  instead of `TlSigningException` when the `Tl-Signature` header is not a JSON object, has fields
  other than `alg`, `kid`, `tl_version`, `tl_headers` and `jku`, or has a non-string value

## 0.4.0

- **Drop support for Python 3.8 and 3.9 (both EOL); minimum is now Python 3.10**
- Widen `cryptography` upper bound from `<47` to `<50` (resolves to 49.x)
- Upgrade dev tooling to latest majors: black 26, flake8 7, mypy 2, pre-commit 4,
  pylint 4, pytest 9, pytest-cov 7, coverage 7.14, requests 2.34
- Update pre-commit hook revisions to match (pre-commit-hooks v6, black 26.5.1,
  flake8 7.3.0; move flake8 hook repo from GitLab to GitHub)
- Update CI test matrix to Python 3.10–3.14
- Regenerate `poetry.lock` with Poetry 2.3.2

## 0.3.9

- Widen `cryptography` upper bound from `<45` to `<47`
- Bump idna from 3.7 to 3.15
- Bump virtualenv from 20.26.6 to 20.36.1
- Regenerate `poetry.lock` with Poetry 2.3.2

## 0.3.8

- Bump cryptography from 43.0.3 to 44.0.3 to address security vulnerabilities

## 0.3.7

- Bump virtualenv from 20.24.5 to 20.26.6

## 0.3.6

- Bump cryptography from 42.0.4 to 43.0.1

## 0.3.5

- Bump idna from 3.4 to 3.7
- Bump requests from 2.31.0 to 2.32.0
- Bump urllib3 from 2.0.7 to 2.2.2
- Bump certifi from 2023.7.22 to 2024.7.4
- Bump setuptools from 68.2.2 to 70.0.0

## 0.3.4

- Bump black from 22.12.0 to 24.3.0

## 0.3.3

- Bump cryptography from 42.0.0 to 42.0.4 to address security vulnerabilities.

## 0.3.2

- Update dependencies.

## 0.2.3

- Improves error handling when parsing and invalid signature.

## 0.2.1

- When verifying permit signed/verified path single trailing slash mismatches.
- Add `path` arg assertions to `TlVerifier.set_path(...)` & `TlSigner.set_path(...)`.
- Add `JwsHeader` `dataclass`.

## 0.1.1

- Added `sign_with_pem and verify_with_pem`.
