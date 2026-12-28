# Research Methodology

## 1. Define authorization and scope

Record the application owner, written authorization, package name, version, hash, test environment, and allowed techniques. Stop if scope is unclear.

## 2. Preserve evidence

Keep an original copy of the artifact. Record SHA-256, tool version, date, OS/API level, and exact commands. Redact tokens, personal data, internal URLs, and identifiers before sharing.

## 3. Triage static results

For each result:
- Reproduce the observation.
- Determine whether the setting applies to the tested build.
- Inspect relevant code and runtime behavior in an authorized lab.
- Consider platform version, target SDK, server-side enforcement, and compensating controls.
- Record false-positive reasoning.

## 4. Validate impact safely

Use a test account and synthetic data. Avoid accessing other users' information, disrupting services, persistence, or actions outside written scope. Prefer a minimal proof that demonstrates the security boundary without exposing real data.

## 5. Report responsibly

Provide a concise summary, affected version, prerequisites, reproducible steps, expected versus actual behavior, impact, evidence, remediation, and disclosure coordination details.

## 6. Close the loop

Retest the fix, document residual risk, remove temporary test accounts/artifacts, and retain only sanitized evidence permitted by the owner.
