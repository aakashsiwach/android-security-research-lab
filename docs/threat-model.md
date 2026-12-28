# Threat Model

## Purpose

Describe the risks considered by this learning tool. This is a lightweight project threat model, not a certification.

## Assets

- APK and decoded manifest files supplied for analysis
- Local reports and research notes
- Developer workstation and Python environment
- GitHub repository and its commit history

## Trust boundaries

- Input files are untrusted and may be malformed.
- Optional APK parsing is performed by a third-party library.
- Report output may contain package names and permission details.
- GitHub is a public destination for committed content.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Malformed APK/XML causes parser failure | Validate input, catch expected errors, test malformed fixtures |
| Untrusted sample targets parser dependencies | Keep dependencies updated; analyze in a disposable environment |
| Sensitive artifact accidentally committed | Ignore APKs/private reports; review diffs before commit |
| False positive is presented as confirmed vulnerability | Label results as leads; require manual validation |
| Analysis tool unexpectedly sends data externally | Keep the implementation offline; review dependencies |
| Scope expands to a third-party target | Require explicit authorization and documented scope |

## Out of scope

This tool does not assess server-side APIs, runtime behavior, native memory safety, cryptographic implementation, authentication flows, or exploitability. Those require separate authorized testing.
