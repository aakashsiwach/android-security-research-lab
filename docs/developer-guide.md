# Developer Guide

## Architecture

`src/python/androidsec/analyzer.py` contains the analysis pipeline:

1. Input validation (APK ZIP or decoded XML path).
2. APK manifest decoding through optional Androguard.
3. XML parsing with the standard library.
4. Deterministic manifest checks that emit structured `Finding` objects.
5. JSON or Markdown rendering.

The analysis core accepts XML text through `analyze_manifest_xml()`, making the rule engine easy to test without shipping APK binaries.

## Design principles

- Offline by default: no network calls, telemetry, or uploads.
- Read-only: input artifacts are never modified.
- Explicit scope: analyze only files you own or are authorized to assess.
- Explainable rules: every finding includes an ID, severity, evidence, and remediation.
- Conservative language: findings are review leads, not proof of exploitability.
- Tests first: add fixtures for both expected positives and negatives.

## Development setup

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,apk]"
```

## Add a rule

1. Choose a stable identifier such as `MANIFEST-006`.
2. Define the exact observable condition.
3. Consider platform and target-SDK defaults.
4. Avoid claiming exploitability from configuration alone.
5. Add a remediation that developers can act on.
6. Add unit tests for positive, negative, and edge cases.
7. Document false positives and platform limitations.

## Run quality checks

```powershell
python -m unittest discover -s tests -v
python -m pytest
ruff check .
```

## Pull request checklist

- [ ] Rule has a stable ID and clear rationale.
- [ ] Tests cover positive and negative cases.
- [ ] No network access or destructive behavior was introduced.
- [ ] Output is deterministic and does not expose secrets.
- [ ] Documentation explains limitations and remediation.
- [ ] No APKs, credentials, personal data, or private reports are included.

## Versioning

The tool is at an initial learning release (`0.1.0`). Avoid promising complete OWASP coverage or production-grade detection until rules have been independently validated.
