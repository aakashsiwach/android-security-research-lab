# Architecture

## High-level flow

```text
CLI arguments
    |
    v
Input validation
    |
    +---- decoded XML ----+
    |                     |
    +---- APK -> Androguard (optional)
                          |
                          v
                 AndroidManifest XML
                          |
                          v
                 Manifest rule engine
                          |
                 +--------+--------+
                 |                 |
                JSON            Markdown
```

## Components

- `androidsec.analyzer.main`: command-line interface and error handling.
- `load_manifest_from_apk`: optional APK decoding adapter.
- `analyze_manifest_xml`: pure analysis function.
- `Finding` and `AnalysisReport`: structured domain models.
- `render_markdown`: human-readable report renderer.

## Current rules

| Rule | Signal | Default severity |
|---|---|---|
| MANIFEST-001 | Application explicitly debuggable | HIGH |
| MANIFEST-002 | Backup enabled or unspecified | MEDIUM |
| MANIFEST-003 | Cleartext traffic explicitly enabled | HIGH |
| MANIFEST-004 | Exported component without component-level permission | MEDIUM |
| MANIFEST-005 | Sensitive runtime permission declared | LOW |

The exported-component rule is intentionally a review lead. A component can be safely exported when it validates callers and inputs or uses other authorization controls. Backup behavior varies by Android version and configuration.

## Trust boundaries

The APK/XML is untrusted input. The tool parses metadata and does not execute code from the analyzed app. Androguard is an optional third-party parser dependency; keep it updated and run analysis in a disposable environment for untrusted samples.
