# Android Security Research Lab

A practical, offline-first learning repository for Android application security and responsible vulnerability research. The first implementation is a Python static analyzer for Android manifest configuration.

> **Authorization:** Analyze only applications and systems you own or are explicitly authorized to test. Findings are review leads, not proof of exploitability.

## Implemented: Android manifest analyzer

The `androidsec` CLI reads a local APK (through optional Androguard) or decoded `AndroidManifest.xml`. It reports:
- Debuggable application builds
- Backup configuration that needs review
- Explicitly permitted cleartext traffic
- Exported components without a component-level permission
- Declared sensitive runtime permissions

It produces JSON or Markdown. It is read-only, does not execute the app, does not connect to a device, and does not upload artifacts.

## Quick start (Windows 10)

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,apk]"
```

Analyze an authorized APK:

```powershell
androidsec --apk .\sample.apk --format md --output .\reports\sample.md
```

Or analyze decoded XML without the APK extra:

```powershell
androidsec --manifest .\AndroidManifest.xml --format json
```

Run tests:

```powershell
python -m pytest
```

See the [User Guide](docs/user-guide.md) for complete setup and usage, and the [Developer Guide](docs/developer-guide.md) to extend the rules.

## Documentation

- [User Guide](docs/user-guide.md) — install, commands, outputs, troubleshooting
- [Developer Guide](docs/developer-guide.md) — architecture, coding, tests, contribution workflow
- [Architecture](docs/architecture.md) — data flow and rule catalog
- [Research Methodology](docs/methodology.md) — authorized testing and evidence handling
- [Threat Model](docs/threat-model.md) — project risks and mitigations
- [Finding Report Template](docs/report-template.md) — consistent vulnerability write-ups
- [Learning Roadmap](docs/roadmap.md) — staged plan toward mobile security research
- [Security Policy](SECURITY.md) and [Contributing](CONTRIBUTING.md)

## Repository layout

```text
src/python/androidsec/  Analyzer package and CLI
tests/                  Unit tests
docs/                   User, developer, architecture, and research docs
labs/                   Guided exercises
.github/workflows/      Automated tests
```

## Important limitations

This is an initial learning tool, not a complete mobile security scanner. It does not inspect runtime behavior, source code, native libraries, network traffic, server-side APIs, or exploitability. Android defaults vary by OS and target SDK. Manually validate every result against the exact build and platform. A clean report is not a security certification.

## License

MIT — see [LICENSE](LICENSE).
