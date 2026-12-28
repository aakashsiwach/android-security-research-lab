# Contributing

Contributions that improve correctness, clarity, tests, and defensive value are welcome.

## Before contributing

- Read the [Developer Guide](docs/developer-guide.md) and [Methodology](docs/methodology.md).
- Keep changes within authorized, non-destructive research.
- Do not include APKs, secrets, personal data, or confidential findings.

## Workflow

1. Open an issue describing the learning goal or bug.
2. Create a focused branch.
3. Add or update tests.
4. Run the test suite and lint checks.
5. Update documentation and rule limitations.
6. Submit a pull request with a clear summary.

## Code standards

- Prefer Python standard library unless a dependency is justified.
- Keep analysis deterministic and offline.
- Give every detection rule a stable ID.
- Explain false-positive conditions.
- Never claim a configuration signal proves exploitability.
