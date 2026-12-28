# Android Security Research Roadmap

A staged plan from foundations to mobile security research. Check an item only after completing and documenting it.

## Stage 0 — Research discipline
- [ ] Define scope, authorization, and safe test environments
- [ ] Learn vulnerability report structure and responsible disclosure
- [ ] Create a lab notebook; sanitize evidence before sharing

## Stage 1 — Core foundations
- [ ] Linux command line, processes, permissions, networking, and logs
- [ ] Python scripting, debugging, Git, and automated testing
- [ ] HTTP(S), DNS, TCP, proxies, certificates, and authentication
- [ ] Java/Kotlin basics and reading Android app code

## Stage 2 — Android platform
- [ ] Android architecture: kernel, framework, ART, apps, and sandbox
- [ ] APK structure, binary XML, DEX, resources, and signing
- [ ] Activities, services, receivers, providers, intents, and exported components
- [ ] Permissions, storage, WebView, and network security configuration
- [ ] Boot, lock screen, encryption, and verified boot concepts

## Stage 3 — Application security
- [ ] Static analysis of an intentionally vulnerable training APK
- [ ] Dynamic analysis in an emulator or authorized test device
- [ ] Inspect network traffic in a controlled lab
- [ ] Review authentication, authorization, storage, cryptography, and API behavior
- [ ] Map findings to OWASP MASVS / MASTG and write a sample report

## Stage 4 — Research tooling
- [x] Build a Python manifest inspection utility (initial version)
- [x] Add JSON/Markdown output and unit tests
- [x] Add checks for selected manifest configuration patterns
- [x] Document false positives, setup, and limitations
- [ ] Add additional checks only with tests and platform-aware rationale

## Stage 5 — Deeper vulnerability research
- [ ] C and memory fundamentals: stack, heap, pointers, debugging
- [ ] ARM64 basics, assembly reading, and crash triage
- [ ] Fuzzing concepts and reproducing crashes in isolated targets
- [ ] Android native components, Binder, kernel attack surface, and mitigations
- [ ] Study public advisories and patches; write root-cause analyses

## Stage 6 — Competition preparation
- [ ] Review current Pwn2Own Mobile rules, categories, and eligibility
- [ ] Build a target-specific research plan from published rules
- [ ] Keep experiments reproducible and within permitted scope
- [ ] Practice documenting a vulnerability chain and impact

## Lab format

Each lab should include objective, authorization/scope, requirements, steps, expected results, findings, limitations, remediation, cleanup, and references.

## Current status

The first deliverable is an offline manifest analyzer. Dynamic analysis, native research, fuzzing, and exploit-development exercises are future learning stages and are not implemented by this initial tool.
