# Lab 01 — Read and Analyze an Android Manifest

## Objective

Run the repository's first static-analysis tool against a harmless sample manifest. Learn how manifest configuration can create review questions without assuming that a finding is automatically exploitable.

## Authorization and safety

This exercise uses a synthetic XML fixture. For APK analysis, use only an app you own or are authorized to assess. Do not upload proprietary apps or personal data to this public repository.

## Requirements

- Python 3.10+
- Repository installed with `python -m pip install -e ".[dev]"`

## Run the exercise

From the repository root:

```powershell
python -m androidsec --manifest .\labs\lab-01\sample-AndroidManifest.xml --format md
```

To save a report locally (the reports directory is intentionally not populated with personal or proprietary data):

```powershell
python -m androidsec --manifest .\labs\lab-01\sample-AndroidManifest.xml --format json --output .\lab-01-report.json
```

## Questions to answer

1. Which manifest settings caused findings?
2. Why is an exported component without a component-level permission a review lead rather than proof of a vulnerability?
3. Why does a declared camera permission not prove the app currently has camera access?
4. Which additional runtime or code-level checks would you perform in an authorized lab?

## Expected learning

You should see a debuggable-build finding, an exported-component review lead, and a sensitive-permission declaration. You should not see a cleartext-traffic finding because the sample explicitly disables it.

## Cleanup

Delete local report files after the exercise if they contain details you do not intend to retain. Never commit real APKs, credentials, or private evidence.
