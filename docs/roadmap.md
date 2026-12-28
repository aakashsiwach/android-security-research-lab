# Android Security Research Roadmap

A staged plan from foundations to mobile security research. Complete exercises in order and record what you learned, commands used, expected results, and cleanup.

## Stage 0 — Research discipline

- [ ] Define scope, authorization, and safe test environments
- [ ] Learn vulnerability report structure: summary, impact, reproduction, evidence, remediation
- [ ] Create a lab notebook and sanitize screenshots/logs before committing

## Stage 1 — Core foundations

- [ ] Linux command line, processes, permissions, networking, and logs
- [ ] Python scripting, debugging, Git, and basic testing
- [ ] HTTP(S), DNS, TCP, proxies, certificates, and authentication concepts
- [ ] Java/Kotlin basics and reading Android app code

## Stage 2 — Android platform

- [ ] Android architecture: kernel, framework, ART, apps, and sandbox
- [ ] APK structure, manifest, DEX, resources, and signing
- [ ] Activities, services, receivers, providers, intents, and exported components
- [ ] Permissions, storage, WebView, network security configuration
- [ ] Boot, lock screen, encryption, and verified boot concepts

## Stage 3 — Application security

- [ ] Static analysis of a training APK
- [ ] Dynamic analysis in an emulator or authorized test device
- [ ] Inspect network traffic in a controlled lab
- [ ] Review authentication, authorization, storage, cryptography, and API behavior
- [ ] Map findings to OWASP MASVS / MASTG and write a sample report

## Stage 4 — Research tooling

- [ ] Build a Python APK metadata / manifest inspection utility
- [ ] Add structured JSON output and unit tests
- [ ] Add safe checks for common insecure configuration patterns
- [ ] Document false positives and limitations

## Stage 5 — Deeper vulnerability research

- [ ] C and memory fundamentals; stack, heap, pointers, and debugging
- [ ] ARM64 basics, assembly reading, and crash triage
- [ ] Fuzzing concepts and reproducing crashes in isolated targets
- [ ] Android native components, Binder, kernel attack surface, and mitigations
- [ ] Study public advisories and patches; write root-cause analyses

## Stage 6 — Competition preparation

- [ ] Review the current Pwn2Own Mobile rules, categories, and eligibility
- [ ] Build a target-specific research plan from the published rules
- [ ] Keep all experiments reproducible and within the permitted scope
- [ ] Practice documenting a vulnerability chain and its impact

## Lab format

Every lab should include:

1. Objective and learning outcomes
2. Authorization / scope and safety notes
3. Requirements and setup
4. Steps and commands
5. Expected output and verification
6. Findings, limitations, and remediation
7. Cleanup and references

## Status

This roadmap is a living document. Check off items only after completing the exercise and documenting the result.
