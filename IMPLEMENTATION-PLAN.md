# Development Roadmap

Follows the seven phases of section 18. Each phase uses the ten-step procedure of section 35 and ends with updated
documents and recorded test results. **Gates need written approval** before work past them starts.

## Gates

| Gate | Before | Needs | Status |
|---|---|---|---|
| G0 | Phase 2 | Architecture and key-management decisions taken by SARC IT | **Passed 2026-12-22** (decisions recorded in DECISIONS-REQUIRED.ar.md) |
| G1 | Any engine / on-USB format code | ADR-0002 approved; WinFsp licence decided | **Passed 2026-12-22** (ADR-0002 accepted, ADR-0005 GPL) |
| G2 | Phase 3 (full backend) | Phase 2 PoC demonstrates every section 18 PoC item on real hardware (section 18: "do not proceed until…") | Open |
| G3 | Phase 6 pilot | Independent (volunteer/academic) review of the format done; findings fixed | Open — **release blocker** |
| G4 | Production | All section 19 acceptance tests and section 36 items | Open |

## Phases

| Phase | Content | Status |
|---|---|---|
| **1 Discovery & architecture** | Requirements analysis, engine evaluation, TPM / AD CS / AD design, key management, DB schema, threat model, roadmap; Security.Core groundwork (policy, trust, leases, sessions); readiness scripts | **Documents done, awaiting review.** Readiness scripts written, not yet run. Core: 77 unit tests pass |
| 2 Security PoC (lab) | **In progress.** Done: encryption engine core (header, chunked AES-256-GCM, random access, tamper/truncation detection), built-in readiness, rollback policy. Remaining: build lab (AD, AD CS with key attestation, 1 TPM + 1 non-TPM workstation, SQL); mTLS with TPM cert; TPM key-release round trip; minimal API issuing leases; minimal encryption round trip **(after G1)**; unauthorized-workstation and server-unavailable rejection | In progress |
| 3 Backend | Security API, AD integration, KMS, USB registration, persistent replay state, auditing | — |
| 4 Windows client | WindowsService, WinFsp host, encryption engine, IPC, WPF client (AR/EN, RTL) | — |
| 5 Admin dashboard | Devices, computers, policies, recovery (two-person), audit reports | — |
| 6 Enterprise deployment | Signed MSI, GPOs, certificate templates, server deployment, monitoring (Wazuh) | — |
| 7 Security validation | Section 19 and section 34 acceptance tests, pen test, crypto review, DR test, pilot | — |

## Immediate next steps

1. Test environment: one Windows Server with AD DS + AD CS, one Windows 11 workstation (TPM on), one spare USB stick. No database server needed (ADR-0007).
2. Next code: directory nodes, WinFsp host, minimal Security API with mTLS, TPM key-release round trip.
3. Publish the repository and ask for volunteer review of docs/EncryptionDesign.md.
4. Move the test project to xUnit on SARC CI (ADR-0004).
