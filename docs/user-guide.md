# User Guide

## What this tool does

The first tool, `androidsec`, performs offline static checks on an Android application's manifest. It reports configuration patterns that deserve review. It does not execute the app, connect to a device, bypass a lock screen, exploit vulnerabilities, or prove that an app is vulnerable.

## Requirements

- Python 3.10 or newer
- Windows 10, macOS, or Linux
- For APK input: optional Androguard dependency
- For XML input: Python standard library only

## Install

From the repository root:

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,apk]"
```

If PowerShell blocks activation, use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` for the current terminal only, or run the venv Python executable directly.

## Analyze an APK

Use an APK that you own or are authorized to assess. The tool reads the APK locally and does not upload it.

```powershell
androidsec --apk .\sample.apk --format json --output .\reports\sample.json
androidsec --apk .\sample.apk --format md --output .\reports\sample.md
```

## Analyze a decoded manifest

```powershell
androidsec --manifest .\AndroidManifest.xml --format md
```

This mode is useful for test fixtures and manifests decoded through an approved local workflow.

## Run tests

```powershell
python -m unittest discover -s tests -v
```

Or, after installing the dev extra:

```powershell
python -m pytest
```

## Understand the output

- **HIGH:** configuration that normally deserves prompt review (for example, a debuggable release build or explicitly allowed cleartext traffic).
- **MEDIUM:** potentially important exposure requiring context (for example, exported components without a component-level permission).
- **LOW:** declared sensitive permissions; declarations alone do not prove misuse.
- **INFO:** contextual notes and manual-review reminders.

A finding is not automatically a vulnerability. Confirm app behavior, Android version, build type, server-side controls, and intended product design before making a claim.

## Troubleshooting

- `APK decoding requires Androguard`: install with `python -m pip install -e ".[apk]"`.
- `APK path must point to a readable ZIP/APK file`: check the path and file integrity.
- `Manifest XML is invalid`: provide decoded XML, not the binary AXML payload extracted directly from an APK.
- `No findings`: this means only that the current rules did not flag the manifest. It is not a security certification.

## Data handling

Do not commit proprietary APKs, personal photos, tokens, signing keys, private reports, or customer data. Store test artifacts locally and commit only sanitized fixtures and reports.
