# Requirements and Traceability Matrix

Source: SARC specification **sections 1–36** (sections 1–21 received 2026-12-21).
IDs are `REQ-<section>.<item>` in the order the items appear in the specification. Sections 1–21 are traced first,
then the itemised matrix for sections 22–36.

## Sections 1–21

| Sec. | Requirement area | Where addressed | Status |
|---|---|---|---|
| 1 | Environment; discovery and readiness assessment | Built into the product (ADR-0006): `Platform.Windows/WindowsReadinessProbe`, `Core/Readiness/ReadinessEvaluator` | Evaluator tested; probe compiles, **not run on Windows** |
| 2 | Strict domain-only access, scenarios A–G; no name/registry/executable-based auth | Core policy + trust; CertificateConfiguration.md | See scenario table below |
| 3 | Access, recovery, cryptographic policies | Core (no offline, no password path), KeyManagement.md, EncryptionDesign.md, DB schema | Design done; crypto Gated (G1) |
| 4 | Engine evaluation; BitLocker not sufficient | ADR-0002, EncryptionDesign §1 | **Accepted 2026-12-22** |
| 5A | WPF client, AR/EN | `src/SARC.USB.Client` | Planned (Phase 4) |
| 5B | Windows Service, least privilege, protected IPC | `src/SARC.USB.WindowsService`; Core SessionController | Core tested; service Planned |
| 5C | Security API, TLS 1.2+/mTLS | `src/SARC.USB.Security.API`; Core leases | Core tested; API Planned |
| 5D | Key Management Service, HSM or interim | KeyManagement.md | Planned |
| 5E | Admin dashboard (14 modules) | `src/SARC.USB.AdminDashboard` | Planned (Phase 5) |
| 6 | Machine certificates, TPM, AD checks, configurable groups | CertificateConfiguration.md, ActiveDirectoryIntegration.md; Core `MachineRecord`, `UsbSecurityGroupOptions`, `RevocationStatus` | Logic tested; Needs-Windows |
| 7 | USB encryption format | `src/SARC.USB.Encryption` (DeviceHeader, EncryptedFile, KeyDerivation) | **PoC implemented and tested** (23 tests); directory nodes / WinFsp Planned; Needs-Review (release blocker) |
| 8 | Envelope encryption, key release, plaintext DEK location | KeyManagement.md §2–3 | Design done; [PoC] items |
| 9 | 18-step unlock workflow | ARCHITECTURE.md §2 | Partly logic-tested |
| 10 | Administrative recovery | DB schema (two-person CHECK), THREAT-MODEL #20 | Schema drafted; Planned |
| 11 | No offline access; document availability impact | Core (no lease ⇒ no access), InfrastructureRequirements §2, SECURITY §1a | Logic tested; impact documented |
| 12 | GPO deployment | ActiveDirectoryIntegration §5 | Planned (Phase 6) |
| 13 | Database (15 tables, constraints, UTC, soft delete, audit). **Deviation: SQLite instead of SQL Server (ADR-0007)** | `src/SARC.USB.Data` | **Implemented and tested** (11 tests on real SQLite files) |
| 14 | Threat model (20 threats × 5 fields) | THREAT-MODEL.md | Draft done |
| 15 | Logging fields, never-log list | DB `AccessLogs`, `AuditEvents` (hash chain) | Schema drafted |
| 16 | UI messages, RTL | Client | Planned |
| 17 | Project structure | Repository layout | Done |
| 18 | Phased method; PoC before product | IMPLEMENTATION-PLAN.md, gates | Followed |
| 19 | 16 acceptance tests | Table below; TEST-RESULTS §2 | Not Run |
| 20 | Engineering rules | No fake crypto, no keys in code, no validation bypass, no infra changes | Met so far |
| 21 | First task deliverables 1–12 | ARCHITECTURE, EncryptionDesign, KeyManagement, CertificateConfiguration, ActiveDirectoryIntegration, InfrastructureRequirements, SQL schema, THREAT-MODEL, README, IMPLEMENTATION-PLAN, SECURITY §1a | Done (drafts for review) |

### Section 2 scenarios and section 19 acceptance tests

| Scenario / test | Expected | Logic evidence (unit) | Acceptance status |
|---|---|---|---|
| A / AT-01 authorized workstation unlocks | Allow | `UserAllow_Grants`, `FullEvidence_IsStrict`, `HappyPath_…` | Not Run |
| B / AT-02, AT-03 personal PC, copied app | Deny | No path exists without a CA-issued TPM cert; `UnregisteredMachine_DeniedEvenWithValidUserRule` | Not Run |
| AT-04 hostname change | Deny | Names never used (type-enforced objectGUID) | Not Run |
| C / AT-05 spoofed domain | Deny | `UnregisteredMachine_DeniedEvenWithValidUserRule` | Not Run |
| AT-06 no valid certificate | Deny | `InvalidChain_IsUntrusted` | Not Run |
| G / AT-07 expired or revoked certificate | Deny | `ExpiredCertificate_IsUntrusted`, `RevokedCertificate_IsUntrusted`, `UnknownRevocationStatus_IsUntrusted` | Not Run |
| D / AT-08 removed from group | Deny | `MachineNotInAuthorizedGroup_Denied` | Not Run |
| E / AT-09 revoked USB | Deny | `RevokedDevice_Denied`, `ServerDenial_Terminates` | Not Run |
| F / AT-10 server unavailable | Deny | `NoLeaseEverReceived_NoAccess`, `NetworkLoss_DoesNotExtendLease` | Not Run |
| AT-11 no password fallback | Deny | No such code path exists | Not Run |
| AT-12 two administrators for recovery | Enforced | DB `CK_Appr_NotSelf` (not executed) | Not Run |
| AT-13 recovery audited | Logged | DB `AuditEvents` (not executed) | Not Run |
| AT-14 metadata tampering detected | Detect | `EveryByteOfHeader_IsAuthenticated`, `AnyFlippedBit_IsDetected`, `ChangedFileId_IsDetected` | Not Run |
| AT-15 removal mid-encryption not marked complete | Detect | `InitializingDevice_IsRefusedForUse`, `TruncationInsideChunk_IsDetected` | Not Run |
| AT-16 KMS unavailable/compromised: no insecure fallback | Deny | No fallback path; `ServerRefusesWhenDecisionDenies` | Not Run |

## Status values (section 35)

| Status | Meaning |
|---|---|
| **Tested** | Implemented and tested (unit level unless stated). |
| **Untested** | Implemented but not tested. |
| **Mock** | Mock implementation. Never used in production paths. |
| **Planned** | Not implemented; scheduled in IMPLEMENTATION-PLAN.md. |
| **Blocked** | Cannot proceed until a decision or dependency is resolved. |
| **Needs-Windows** | Needs real Windows / AD / TPM / USB infrastructure to implement or prove. |
| **Needs-Review** | Needs independent security or cryptographic review. |

A requirement can carry more than one status. **"Tested" here means unit-tested logic only.** No
requirement is complete until its section 34/36 acceptance test passes on real infrastructure.

Code paths are relative to `src/SARC.USB.Security.Core/`. Test names refer to `tests/UnitTests/SARC.USB.Security.Core.Tests/`.
Evidence = TEST-RESULTS.md run **TR-0003**. Encryption test names refer to `tests/EncryptionTests/SARC.USB.Encryption.Tests/`.

## 22. Continuous authorization and session security

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| REQ-22.1 | Configurable heartbeat, default 30 s | `Sessions/SessionOptions.cs` | `DefaultTimings_Are30sHeartbeatAnd60sLease`, `Renewal_KeepsSessionAlivePastFirstLease` | Tested; Needs-Windows (service timer) |
| REQ-22.2 | Short-lived lease, default 60 s | `SessionOptions`, `Leases/LeaseIssuer.cs`, `Leases/LeaseClient.cs` | `HappyPath_LeaseExpiresAfter…`, `UnsafeTimingConfigurations_AreRejected` | Tested |
| REQ-22.3 | Periodic server-side reauthorization | `LeaseIssuer.Issue` requires a fresh `AccessDecision` per heartbeat | `Renewal_KeepsSessionAlivePastFirstLease`, `ServerRefusesWhenDecisionDenies` | Tested (logic); Planned (server API) |
| REQ-22.4 | Automatic termination on expiry | `SessionController.IsAccessAllowed` / `PollAsync` | `ExpiredLease_BlocksAccessImmediately…` | Tested |
| REQ-22.5 | Active USB revocation enforcement | `AccessPolicyEvaluator` (DeviceRevoked) + `SessionController.OnServerDeniedAsync` | `RevokedDevice_Denied`, `ServerDenial_Terminates` | Tested (logic); Planned (push revocation) |
| REQ-22.6 | Active workstation revocation enforcement | as above (MachineRevoked) | `RevokedMachine_Denied`, `ServerDenial_Terminates` | Tested (logic) |
| REQ-22.7 | User logoff detection | `SessionController.OnUserLogoffAsync` | `Logoff_Terminates` | Tested (logic); Needs-Windows (session-change events) |
| REQ-22.8 | Configurable workstation lock behaviour | `WorkstationLockBehavior`, `OnWorkstationLockAsync` | `Lock_DefaultTerminates`, `Lock_BlockMode_…` | Tested (logic); Needs-Windows |
| REQ-22.9 | Sleep and hibernation handling | `OnSuspendAsync` / `OnResumeAsync` | `Suspend_TerminatesAndZeroizes_ResumeCannotRevive` | Tested (logic); Needs-Windows (power events) |
| REQ-22.10 | Windows Service failure handling | `OnServiceStoppingAsync` (graceful only) | `ServiceStopping_Terminates` | Partial. Crash/kill path needs driver-side fail-closed: Planned, Needs-Windows |
| REQ-22.11 | Safe handling of network disconnection | Lease runs out, no extension (ASSUMPTIONS C-09) | `NetworkLoss_DoesNotExtendLease` | Tested |
| REQ-22.12 | Protection against local clock manipulation | Monotonic expiry (ADR-0003) | `LeaseLifetimeIgnoresWallClock` | Tested; Needs-Review |
| REQ-22.13 | Protection against token replay | Nonce + sequence (`ReplayGuard.cs`, `LeaseClient`) | `ReplayedRequest_…`, `RequestWithOldSequence…`, `ReplayedLeaseResponse_…`, `AcceptedResponse_IsSingleUse` | Tested; Needs-Review |
| REQ-22.14 | No reusable offline authorization tokens | Leases are memory-only, single-use, ≤ 60 s | `AcceptedResponse_IsSingleUse` | Tested (logic) |
| REQ-22.15 | No persistent plaintext key caching | `Security/SensitiveBuffer.cs` | `SensitiveBuffer_ZeroesOnDisposeAndSource` | Partial; VirtualLock / pagefile: Planned, Needs-Windows |
| REQ-22.16 | No silent extension of expired authorization | `SessionController.Renew` | `RenewalArrivingAfterExpiry_DoesNotReviveSession`, `ResponseArrivingAfterValidity_IsRejected` | Tested |
| REQ-22.17 | Safe termination & filesystem consistency procedure | `SessionController.TerminateAsync` (block → flush → force → zeroize) | `HungFlush_IsForcedAfterDeadline`, `FailingFlush_…`, `ConcurrentTerminations_…` | Tested (logic); Needs-Windows (real dismount) |
| REQ-22.18 | Immediately prevent new access; bounded shutdown | `BlockNewAccess` runs before first await | `ExpiredLease_BlocksAccessImmediately…` | Tested (logic) |
| REQ-22.19 | Document that termination cannot retract extracted plaintext/keys | SECURITY.md §3 | — | Documented |

## 23. User and department access control

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| REQ-23.1 | AD computer identity | `SubjectKind.Computer` | `ComputerAllow_GrantsOnlyOnThatComputer` | Tested |
| REQ-23.2 | AD user identity | `SubjectKind.User` | `UserAllow_Grants`, `RuleForOtherUser_DoesNotGrant` | Tested |
| REQ-23.3 | AD security groups | `SubjectKind.Group` | `GroupAllow_GrantsOnlyToMembers` | Tested (logic); Planned (AD resolution) |
| REQ-23.4 | Departments | `SubjectKind.Department` | `DepartmentAllow_Grants` | Tested (logic); how departments map to AD: Open (A-03) |
| REQ-23.5 | Individual USB devices | `DeviceScopeKind.SpecificDevice` | `SpecificDeviceRule_MatchesOnlyThatDevice` | Tested |
| REQ-23.6 | Device ownership | `DeviceScopeKind.OwnedByRequestingUser` | `OwnedByRequestingUser_MatchesOnlyOwner` | Tested |
| REQ-23.7 | Read-only permissions | `AccessRights.Read`, Deny Write | `AllowReadOnly_…`, `DenyWrite_DowngradesToReadOnly` | Tested |
| REQ-23.8 | Read/write permissions | `AccessRights.ReadWrite` | `UserAllow_Grants` | Tested |
| REQ-23.9 | Temporary access | `ValidFromUtc`/`ValidUntilUtc`; lease capped | `TemporaryAccess_…`, `LeaseIsCappedByTemporaryAccessWindow` | Tested |
| REQ-23.10 | Explicit access denial | `RuleEffect.Deny` | `ExplicitDeny_BeatsAnyNumberOfAllows` | Tested |
| REQ-23.11 | Deny by default | `AccessPolicyEvaluator` | `NoRules_Denies`, `MalformedRule_FailsClosed` | Tested |
| REQ-23.12 | Explicit deny takes precedence | `AccessPolicyEvaluator` | `ExplicitDeny_BeatsAnyNumberOfAllows` | Tested |
| REQ-23.13 | Server-side identity, stable AD identifiers | `DirectoryObjectId` (objectGUID), `ValidatedPrincipal` | `EmptyGuidIsNotAValidIdentity` | Tested (types); Planned, Needs-Windows (Kerberos/mTLS validator) |
| REQ-23.14 | Never trust client usernames/department claims | Evaluator accepts only `ValidatedPrincipal` | Enforced by type system | Untested end-to-end; Planned |

## 24. Endpoint trust levels

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| REQ-24.1 | STRICT: cert, TPM 2.0 non-exportable key, attestation, AD auth, supported/patched OS | `Trust/EndpointTrust.cs` (cert, TPM, OS); AD checks in `AccessPolicyEvaluator` | `FullEvidence_IsStrict`, `TpmKeyWithoutVerifiedAttestation_IsNotStrict`, `MachineNotInAuthorizedGroup_Denied` | Tested (decision logic); verifiers Planned, Needs-Windows |
| REQ-24.2 | COMPATIBILITY: explicit approval, documented exception, extra controls, time-limited | `CompatibilityApproval` | `SoftwareKeyWithApproval_…`, `ExpiredOrOverlongOrMisboundApproval_IsUntrusted` | Tested |
| REQ-24.3 | UNTRUSTED: denied | `EndpointTrustEvaluator`, `AccessPolicyEvaluator` | `SoftwareKeyWithoutApproval_IsUntrusted`, `InsufficientEndpointTrust_Denied` | Tested |
| REQ-24.4 | STRICT is the default | `EndpointTrustPolicy.MinimumLevel` | `DefaultPolicyIsStrict` | Tested |
| REQ-24.5 | Never silently downgrade | Endpoint below minimum is refused, never relabelled | `SoftwareKeyWithApproval_IsCompatibility_ButRefusedUnderStrictPolicy` | Tested |
| REQ-24.6 | Evaluate Secure Boot, security health, OS posture where reliable | `PostureSignal` tri-state | `SecureBoot_OnlyVerifiedBadFails`, `UnpatchedOs_…` | Tested (logic); attestation source: Planned, Needs-Windows |

## 25. High availability and disaster recovery

| ID | Requirement | Status |
|---|---|---|
| REQ-25.1–25.13 | Redundant API (**reduced to one active server + restore, ADR-0007**), database backup/recovery, encrypted backups, KEK backup, HSM backup, off-site backups, DR environment, CA recovery, RPO/RTO, restoration testing, monitoring, separation of duties, ransomware protection | Planned (Phase 5), Needs-Windows |
| REQ-25.14 | DR must not introduce an offline USB unlock | Design constraint recorded in ARCHITECTURE.md §7 | Planned |
| REQ-25.15 | Backups not declared successful until restore tested | Process rule; TEST-RESULTS register T34.22/T34.23 | Planned |
| REQ-25.16 | No irreversible key deletion without approval + retention policy | Planned (Phase 3, two-person rule) |
| Closed gap | Replay-guard and lease-sequence state persisted in SQLite (`SqliteReplayGuard`) | Tested |

## 26. USB identity and cloning protection

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| REQ-26.1 | Serial numbers / GUIDs are not proof of identity | Device identity is a server-issued DeviceId in authenticated metadata (design) | — | Documented; Planned |
| REQ-26.2 | Authenticated device metadata | — | — | Blocked (depends on ADR-0002 format) |
| REQ-26.3 | Cryptographically protected registration records | — | — | Planned (Phase 2) |
| REQ-26.4 | Duplicate identity detection | `AccessPolicyEvaluator` concurrency check | `SecondConcurrentSessionOnOtherMachine_DeniedAsSuspectedClone` | Tested (logic) |
| REQ-26.5 | Configurable concurrent session restrictions | `DeviceRecord.MaxConcurrentSessions` | same, `OwnSessionDoesNotCount…` | Tested |
| REQ-26.6 | Suspicious cloning alerts | `AccessDecision.SuspectedClone` flag | `OlderKeyVersion_…`, `SecondConcurrentSession…` | Flag Tested; alert delivery Planned |
| REQ-26.7 | Metadata rollback detection where feasible | Key-version mismatch + `DeviceGenerationPolicy` | `OlderKeyVersion_…`, `Generation_OlderIsRollback_NewerIsForgery` | Tested (logic); Needs-Review |
| REQ-26.8 | Key-version validation | `PresentedKeyVersion` vs `CurrentKeyVersion` | as above | Tested |
| REQ-26.9 | Device lifecycle tracking | `DeviceLifecycleState` | `SuspendedOrUnregisteredDevice_Denied` | Partial; Planned |
| REQ-26.10 | Evaluate hardware-backed USB identity | — | — | Planned |
| REQ-26.11 | Document commodity USB limits; detection ≠ prevention | SECURITY.md §4 | — | Documented |

## 27. Secure key lifecycle — **Blocked** by ADR-0002

| ID | Requirement | Status |
|---|---|---|
| REQ-27.1–27.5 | Lifecycle for DEKs, KEKs, machine certificates, CA keys, recovery credentials | Blocked (DEK/KEK format), Planned |
| REQ-27.6 | Distinguish rotation, rewrapping, re-encryption, revocation, expiry, archival, recovery, destruction | Planned (definitions drafted in ARCHITECTURE.md §6) |
| REQ-27.7 | Crash-safe transactional key transitions | Blocked |
| REQ-27.8 | Interrupted rotation cannot lose data | Blocked |
| REQ-27.9 | Prevent key-version rollback | Partial: server-side check exists (REQ-26.8) |
| REQ-27.10 | Document revocation effect on sessions and exposed keys | SECURITY.md §3 — Documented |

## 28. Encryption engine validation — **Blocked**

| ID | Requirement | Status |
|---|---|---|
| REQ-28.1 | Evaluate all engines against every mandatory requirement | ADR-0002 (desk evaluation; lab verification Planned) |
| REQ-28.2 | XTS/CBC ≠ authenticated encryption | ADR-0002 — Documented |
| REQ-28.3 | Do not relax AE requirement | ADR-0002 — no relaxation made |
| REQ-28.4 | Document conflict; get approval before implementation | ADR-0002 — **Approved 2026-12-22** |
| REQ-28.5 | Address nonce uniqueness … cryptographic agility, long-term compatibility (12 items) | Nonce uniqueness, tag verification, random-access writes, truncation, metadata authentication, format versioning, key separation: **implemented and tested**. Crash consistency: torn writes detected, not repaired. Data rollback: device-level only. Agility: suite ID in header |
| REQ-28.6 | Independent cryptographic design review before production | Needs-Review |

## 29. Endpoint data leakage protection

| ID | Requirement | Status |
|---|---|---|
| REQ-29.1 | Evaluate Defender Device Control, Endpoint DLP, App Control, Credential Guard, disk encryption, Wazuh, WEF | Planned (Phase 4); licensing not assumed (B-05) |
| REQ-29.2 | Evaluate plaintext exposure: temp files, pagefile, hiberfil, crash dumps, Search indexing, Office AutoSave, caches, clipboard, local copies, memory inspection | Initial analysis in SECURITY.md §5; Planned, Needs-Windows |
| REQ-29.3 | Implement mitigations, document residual risk | Partial (hibernation: session ends on suspend); rest Planned |
| REQ-29.4 | Never claim encryption alone prevents exfiltration | SECURITY.md §1 — Documented |

## 30. Application security and supply chain

| ID | Requirement | Implementation | Status |
|---|---|---|---|
| REQ-30.1–30.3 | Authenticode, signed MSI, signed updates | Code signing via SARC's own AD CS (ADR-0005) | Planned (Phase 6) |
| REQ-30.4 | Update rollback protection | — | Planned |
| REQ-30.5–30.6 | Install directory ACLs, service configuration | — | Planned, Needs-Windows |
| REQ-30.7 | Authenticated, authorized local IPC | — | Planned (Phase 1) |
| REQ-30.8 | Dependency version pinning | `Directory.Packages.props` (central management, no packages yet), `global.json` | Implemented |
| REQ-30.9–30.13 | SBOM, SCA, SAST, secret scanning, vulnerability scanning | .NET analyzers on, warnings as errors (partial SAST) | Partial; rest Planned |
| REQ-30.14–30.16 | Secure CI/CD, protected signing keys, patch management | — | Planned |
| REQ-30.17 | No untrusted binaries | Phase 0 uses only the .NET SDK from Ubuntu's archive; no third-party packages | Met for Phase 0 |
| REQ-30.18 | No insecure dev settings in production | No dev-only switches exist yet | Met for Phase 0; re-check each phase |
| REQ-30.19 | Verify licensing/maintenance of dependencies | No third-party dependencies | Met for Phase 0 |

## 31. Platform compatibility

| ID | Requirement | Status |
|---|---|---|
| REQ-31.1 | Supported-platform matrix (Win 10 LTSC/ESU, Win 11, Server, SQLite ≥ 3.24, .NET 10, TPM, AD levels, AD CS, HSM, CPU, filesystems) | Planned (Phase 1); needs SARC inventory |
| REQ-31.2 | Reject unsupported/unpatched OS by default | Logic Tested (`UnpatchedOs_IsUntrustedEvenWithApproval`); OS-version source Planned |
| REQ-31.3 | Document hardware requirements and licensing costs | Planned |
| REQ-31.4 | Don't assume optional Microsoft products are licensed | ASSUMPTIONS B-05 — Documented |

## 32. Administrative security

| ID | Requirement | Status |
|---|---|---|
| REQ-32.1–32.10 | Separate roles, MFA, secure admin workstations, separation of duties, privileged session expiry, two-person approval, tamper-evident logs, log-deletion protection, retention, alerts | Planned (Phase 3) |
| REQ-32.11 | Same admin cannot create and approve a recovery request | Planned (Phase 3) |
| REQ-32.12 | Approval bound to USB, operation, workstation, expiry | Planned (Phase 3) |
| REQ-32.13 | Recovery authorization single-use | Planned (Phase 3) — will reuse nonce/sequence pattern from leases |

## 33. Performance — all **Planned**, targets unverified until measured

REQ-33.1–33.13 (throughput, latency, memory, CPU, capacity, file size, concurrent requests/sessions, DB growth, log retention, start-up time, availability). Cannot be measured until an encryption engine exists (ADR-0002).

## 34. Acceptance tests

Register with Pass / Fail / Not Run status for all 26 tests: TEST-RESULTS.md §2.

## 35. Development rules

| ID | Requirement | Status |
|---|---|---|
| REQ-35.1 | Maintain the listed documents and docs/adr | Implemented (this repository) |
| REQ-35.2 | ADRs for significant decisions | ADR-0001 … 0004 |
| REQ-35.3 | Ten-step phase procedure | Followed for Phase 0, see PROGRESS.md |
| REQ-35.4 | Never fabricate results | TEST-RESULTS.md contains only real runs |
| REQ-35.5 | Distinguish status categories | This matrix |
| REQ-35.6 | No mock crypto/auth in production paths | No mocks in `src/`; fakes exist only in `tests/` |
| REQ-35.7 | Don't modify production AD/GPO/PKI/DB/USB automatically | Nothing in Phase 0 touches infrastructure |
| REQ-35.8 | Isolated lab for destructive/integration tests | Required from Phase 1 (Needs-Windows) |
| REQ-35.9 | Stop at security gates without approval | Engine work stopped at Gate G1 (ADR-0002) |
| REQ-35.10 | Traceability matrix | This document |
| REQ-35.11 | Not production-ready because it compiles/tests pass | Stated in README and PROGRESS |

## 36. Final security release gate — **all Not Met**

All 15 gate items (architecture review, independent crypto review, threat model, security PoC, real
AD / certificate / TPM / USB tests, penetration test, DR test, dependency review, code-signing
verification, pilot, residual-risk acceptance, formal SARC IT authorization) are **not met**.
Current release blockers: ADR-0002 decision, missing sections 1–21, all Needs-Windows items.
