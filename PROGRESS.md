# Progress

**Overall: Phase 2 (Security proof of concept) in progress. Not production-ready.**
Section 19 acceptance tests: 0 of 16 run. Section 36 release gate: 0 of 15 met.

## Decisions (2026-12-22)

Engine approved (ADR-0002) · fully open source, zero cost (ADR-0005) · readiness built into the app (ADR-0006) ·
KEK held by the project owner with a sealed copy at management · short behaviour questions: defaults apply.

## Component status

| Component | Status |
|---|---|
| Security.Core: policy, trust, leases, replay, sessions, key buffer, groups, rollback policy, readiness evaluator | Implemented and tested (87 unit tests) |
| Encryption engine core: device header, chunked AES-256-GCM files, random access | **Implemented and tested** (23 unit tests, Linux). Not yet on Windows / physical USB |
| Encryption: directory nodes (encrypted names), initialization workflow | Planned (next) |
| WinFsp filesystem host | Planned (next); needs Windows |
| Built-in readiness probe (Windows) | Compiles; **not run on Windows** |
| Security API (mTLS), TPM key release | Planned (next); needs the lab |
| KMS, Windows Service, WPF client, Dashboard, Recovery | Planned |
| Central database (embedded SQLite, ADR-0007): schema, migrations, persistent replay guard | **Implemented and tested** (11 tests, Linux); not yet run on Windows |
| Independent review of the format | **Not done — release blocker** (volunteer/academic, ADR-0005) |

Mock implementations in production paths: **none**.

## What is needed from SARC to continue

1. **Windows build pipeline:** a GitHub repository with Windows build machines (free for public repositories) to
   build and test the Windows parts (WPF client, service, WinFsp drive, installer) — awaiting Ali's go-ahead.
2. **A test setup** (no database server needed): one Windows Server with AD DS + AD CS, one Windows 11 PC with TPM on,
   one spare USB stick. Needed to prove TPM, certificates and the USB drive on real hardware.
3. Optionally: answers to the six short behaviour questions (defaults are used meanwhile).

## Next development steps (no lab needed)

1. Encrypted directory nodes and the USB initialization workflow (with confirmation and verification).
2. Minimal Security API skeleton with lease endpoint and mTLS configuration (testable on Linux with test certificates).
3. Move tests to xUnit when CI with NuGet access exists (ADR-0004).
