# Progress

**Overall: Phase 2 (Security proof of concept) in progress. Not production-ready.**
Repository: https://github.com/alihadid96/SARC-USB-Secure (public, GPL-3.0). Every push is built and tested on Windows and Linux.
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
| Built-in readiness probe (Windows) | **Ran on Windows Server 2025 (CI)**, correct output; not yet on a Windows 10/11 client with TPM |
| Windows Service (`SarcUsbService.exe`): USB detection, readiness, ACL-protected named pipe | **Built and smoke-tested on Windows** (TR-0006) |
| WPF client (`SarcUsbSecure.exe`): Arabic/English, RTL, drives + readiness | **Built and smoke-tested on Windows** (TR-0006); actions (encrypt/unlock) disabled until the server exists |
| Security API (`SarcUsbServer.exe`): mutual TLS 1.2/1.3, pinned SARC CA, revocation fail-closed, TPM attestation OIDs, lease endpoint, access log | **Implemented; 15 end-to-end TLS tests on Linux and Windows** (TR-0007) |
| SARC-only USB (decision 2026-12-22): service blocks non-SARC USB drives and USB disks; readiness checks the Windows policy; GPO guide | **Built and smoke-tested on Windows** (TR-0008); blocking a physical USB **not yet tested** |
| AD lookup (LDAP) and user authentication (Kerberos) | **Next.** Until then the server refuses every request (fail closed) |
| TPM key release, DEK delivery, client "Unlock" | Planned after AD/Kerberos |
| KMS, Dashboard, Recovery, installer (MSI) | Planned |
| Central database (embedded SQLite, ADR-0007): schema, migrations, persistent replay guard | **Implemented and tested** (11 tests, Linux); not yet run on Windows |
| Independent review of the format | **Not done — release blocker** (volunteer/academic, ADR-0005) |

Mock implementations in production paths: **none**.

## What is needed from SARC to continue

1. ~~Windows build pipeline~~ — **done** (GitHub Actions, TR-0005).
2. **A test setup** (no database server needed): one Windows Server with AD DS + AD CS, one Windows 11 PC with TPM on,
   one spare USB stick. Needed to prove TPM, certificates and the USB drive on real hardware.
3. Optionally: answers to the six short behaviour questions (defaults are used meanwhile).

## Next development steps (no lab needed)

1. Encrypted directory nodes and the USB initialization workflow (with confirmation and verification).
2. Minimal Security API skeleton with lease endpoint and mTLS configuration (testable on Linux with test certificates).
3. Move tests to xUnit when CI with NuGet access exists (ADR-0004).
