# Test Results

Only real runs are recorded here. Nothing is marked passed unless it was executed.

## 1. Run log

### TR-0008 — SARC-only USB enforcement (build and smoke test on Windows)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 11:02 |
| Run | https://github.com/alihadid96/SARC-USB-Secure/actions/runs/51040424705 (commit e9a4338) |
| Result | Core 98/98 · Encryption 26/26 · Data 11/11 · Platform 1/1 · API 15/15 on Windows and Linux; service + client smoke test OK |
| Observed on Windows | Service reports `usbEnforcement: SarcOnly`; new readiness check `usbpolicy` = **Fail** (correct: GitHub VM has no Group Policy); client shows 8 checks |
| Unit-tested | Only SARC drives allowed; foreign and damaged-header drives blocked in SarcOnly, reported in AuditOnly; unknown mode value ⇒ strictest; policy check Pass (user config) / Warning (computer config only or no user) / Fail (none) |

**Not tested (needs physical hardware):** actual blocking of a real USB stick and of a USB hard disk
(`UsbVolumes.Block`, `IsOnUsbBus`); whether Computer-Configuration "Deny all access" also blocks the SYSTEM service.

### TR-0007 — Security API over real mutual TLS (Linux and Windows)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 10:30 |
| Run | https://github.com/alihadid96/SARC-USB-Secure/actions/runs/51028238643 (commit bd82883) |
| Setup | Real Kestrel HTTPS server on a random loopback port, test certificate authority (ECDSA P-256), real SQLite file, Core `LeaseClient` verifying the returned signature. TLS by OpenSSL (Linux) and **SChannel (Windows Server 2025)** |
| Result | API 15/15 on both; Core 96/96 · Encryption 26/26 · Data 11/11 · Platform 1/1; service + client smoke test still OK |
| Covered | AT-01 (authorized → verifiable lease), AT-02/03 (other CA → TLS handshake refused), AT-05 (unregistered computer), AT-06 (no certificate → refused), AT-07-like (expired → `CertificateExpired`), AT-08 (removed from group), AT-09 (revoked USB), scenario F (AD unreachable → 503), no/weak TPM attestation → refused, replay → 409, same USB on two computers → refused, session takeover → refused, access log for allow and deny, NoCheck revocation refused by configuration |

Mutation check (reverted): TLS accepting any certificate → caught; session takeover allowed → caught; expired
certificate accepted → caught; TPM policy ignored → **not caught at first** (test certificate had no policy at all),
so `WeakAttestationPolicy_Is403` (certificate carrying the weak "user credentials" OID) was added and catches it.

**Limits:** revocation ran in NoCheck mode (no CRL server in CI; production refuses NoCheck). AD and user identity
are test implementations in the test project; production placeholders refuse every request until LDAP and Kerberos are added.

### TR-0006 — Windows Service and WPF client on Windows (GitHub Actions)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 09:47 |
| Run | https://github.com/alihadid96/SARC-USB-Secure/actions/runs/51025736731 (commit e50d922) |
| Windows machine | GitHub-hosted Windows Server 2025 (build 26100), 1024×768 desktop |
| Build | Full solution incl. WPF client and Windows Service: 0 errors, 0 warnings |
| Unit/integration tests on Windows | Core 92/92 · Encryption 26/26 · Data 11/11 · Platform 1/1 |
| Smoke test (executed, not simulated) | `SarcUsbService.exe` installed with `sc.exe create`, started → **Running**. Named-pipe `GetStatus` from PowerShell → `ok: true`, 7 readiness checks, verdict NeedsAction. `SarcUsbSecure.exe` started and still running after 12 s. Service stopped and removed. |
| Screenshot | Client in Arabic, right-to-left, "connected to the service" banner, readiness checklist with fixes; correct for a VM without TPM/domain |
| Package | Self-contained single-file `SarcUsbSecure.exe` (~140 MB) and `service/SarcUsbService.exe` (~76 MB), SHA256SUMS.txt; downloadable as artifact `SARC-USB-Secure-windows-x64` |

Fixed during this work: checksum step hashed its own output file (CI failure); version line showed the full commit hash.
**Not tested:** behaviour with a real USB stick inserted (GitHub VMs have none), a domain-joined Windows 10/11 client with TPM.

### TR-0005 — First run on Windows (GitHub Actions)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 08:39 |
| Run | https://github.com/alihadid96/SARC-USB-Secure/actions/runs/51012863377 (commit 8430945) |
| Windows machine | GitHub-hosted, **Windows Server 2025** Datacenter, build 26100, image windows-2025-vs2026; .NET 10.0.x |
| Build | 0 errors, 0 warnings |
| Result on Windows | Core 87/87 · Encryption 23/23 (AES-GCM through Windows CNG) · Data 11/11 (**winsqlite3.dll, SQLite 3.53.4**, no SQLite shipped with the app) · Platform 1/1 |
| Result on Linux (same run) | all suites passed |
| Readiness probe output (Windows) | OS build 26100 ServerDatacenter, domain joined False, TPM not present, PCP unavailable, Secure Boot off, no SARC certificates → verdict NeedsAction. **Correct for a GitHub VM.** |

**Bugs found by this run (fixed in the next commit):**
1. Windows Server 2025 was labelled "Windows 11 build 26100" (server and client share build numbers). Fix: read
   `InstallationType`; server editions now get a Warning. Test `ServerOs_IsNotReportedAsWindows11` added.
2. The throughput line always said "Linux container". Fix: prints the real OS and CPU count.

**Still not run anywhere:** a Windows 10/11 *client*, a real TPM, a domain-joined machine, SARC certificates, a physical USB.

### TR-0004 — Embedded SQLite database (ADR-0007)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 08:32 |
| Environment | Ubuntu 24.04 x86_64, .NET SDK 10.0.116, system libsqlite3 3.45.1 (on Windows the same code loads winsqlite3.dll — **not yet run on Windows**) |
| Build | 0 errors, 0 warnings |
| Result | Core 87/87 · Encryption 23/23 · **Data 11/11** — all exit code 0 |
| Scope | Real SQLite database files on disk: schema creation, constraints, two-person rule, append-only audit, persistent replay guard across a simulated restart, end-to-end lease replay rejection after restart |

Mutation check (all reverted, all caught): two-person CHECK removed; nonce not stored; foreign keys disabled
(caught by the start-up self-check, which refuses to open the database); audit delete trigger disabled.

Data test output:

```
PASS  DatabaseTests.ActiveDeviceWithoutInitialization_IsRejected  (18 ms)  [Section 7 / AT-15: device cannot be Active before initialization completes]
PASS  DatabaseTests.AuditEvents_AreAppendOnly  (8 ms)  [Section 32: tamper-evident, undeletable audit]
PASS  DatabaseTests.ForeignKeys_AreEnforced  (5 ms)  [Section 13: foreign keys enforced]
PASS  DatabaseTests.HostileStringParameter_IsStoredLiterally  (5 ms)  [Security: parameters are bound, never concatenated]
PASS  DatabaseTests.InvalidNonce_IsRejectedBeforeTouchingDatabase  (6 ms)
PASS  DatabaseTests.LeaseIssuer_WithSqliteGuard_RejectsReplayAfterRestart  (23 ms)  [T34.06 end to end with persistent guard]
PASS  DatabaseTests.NewerSchema_IsRefused  (5 ms)  [Safety: old program never opens a newer database]
      SQLite library version: 3045001
PASS  DatabaseTests.OpenAndMigrate_CreatesSchemaOnce  (5 ms)  [ADR-0007: embedded SQLite, no server install]
PASS  DatabaseTests.ReplayState_SurvivesRestart  (7 ms)  [THREAT 26: server restart does not forget replay state]
PASS  DatabaseTests.SecondActiveKek_IsRejected  (4 ms)  [Key management: only one active KEK]
PASS  DatabaseTests.TwoPersonRule_IsEnforcedByDatabase  (5 ms)  [AT-12 / section 32: same administrator cannot approve own recovery]

Total: 11  Passed: 11  Failed: 0  Time: 99 ms
```

### TR-0003 — Phase 2 PoC: encryption engine core and built-in readiness

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-22 08:15 |
| Environment | Ubuntu 24.04 x86_64 (Linux container, 2 vCPU), .NET SDK 10.0.116. AES-GCM via OpenSSL on Linux (CNG on Windows) |
| Commands | `dotnet build -c Release`; `dotnet run --project tests/UnitTests/SARC.USB.Security.Core.Tests -c Release --no-build`; `dotnet run --project tests/EncryptionTests/SARC.USB.Encryption.Tests -c Release --no-build` |
| Build | 0 errors, 0 warnings |
| Result | Core **87/87 passed**; Encryption **23/23 passed**; both exit code 0 |
| Scope | Real AES-256-GCM encryption and decryption in memory. **No Windows, TPM, physical USB, WinFsp, AD or SQL involved.** `WindowsReadinessProbe` compiled but **not run**. |

Mutation check (all reverted): encryption final-flag removed → caught; chunk index removed from AAD → caught;
fixed nonce → caught; old final chunk not re-encrypted on growth → **not caught at first**, so
`AppendAtExactChunkBoundary_RoundTrips` was added and then caught it; rollback accepted as committed → caught.

Throughput (informational only, section 33 requires representative hardware): 32 MiB in memory, encrypt ≈1.5 GiB/s, decrypt ≈1.5 GiB/s.

Build output:

```
    0 Error(s)
    0 Warning(s)
Build succeeded.
```

Core test output:

```
PASS  LeaseTests.AcceptedResponse_IsSingleUse  (30 ms)  [REQ-22.14 no reusable tokens]
PASS  LeaseTests.AllZeroNonce_IsRejected  (1 ms)
PASS  LeaseTests.DefaultTimings_Are30sHeartbeatAnd60sLease  (0 ms)  [REQ-22 defaults]
PASS  LeaseTests.HappyPath_LeaseExpiresAfterConfiguredDurationOnMonotonicClock  (0 ms)  [REQ-22.2 short-lived lease]
PASS  LeaseTests.LeaseForAnotherComputer_IsRejected  (0 ms)
PASS  LeaseTests.LeaseFromUntrustedKey_FailsSignature  (0 ms)
PASS  LeaseTests.LeaseIsCappedByTemporaryAccessWindow  (0 ms)  [REQ-23.9 temporary access caps lease]
PASS  LeaseTests.LeaseLifetimeIgnoresWallClock  (0 ms)  [T34.07 local clock manipulation]
PASS  LeaseTests.ReplayedLeaseResponse_IsRejectedByClient  (0 ms)  [REQ-22.13 token replay]
PASS  LeaseTests.ReplayedRequest_IsRejectedByServer  (1 ms)  [T34.06 replayed authorization requests]
PASS  LeaseTests.RequestWithOldSequenceButNewNonce_IsRejected  (0 ms)  [T34.06 replayed authorization requests]
PASS  LeaseTests.ResponseArrivingAfterValidity_IsRejected  (0 ms)  [REQ-22 no silent extension]
PASS  LeaseTests.ResponseToSupersededRequest_IsRejected  (0 ms)
PASS  LeaseTests.SequentialHeartbeats_AllAccepted  (2 ms)
PASS  LeaseTests.ServerRefusesWhenDecisionDenies  (0 ms)
PASS  LeaseTests.TamperedLease_FailsSignature  (0 ms)
PASS  LeaseTests.UnsafeTimingConfigurations_AreRejected  (1 ms)
PASS  LeaseTests.ValidityCountsFromRequestSendTime  (0 ms)  [REQ-22 network delay cannot lengthen lease]
PASS  PolicyTests.AllowReadOnly_GrantsReadOnly  (5 ms)  [REQ-23.7]
PASS  PolicyTests.CompatibilityExpiry_CapsDecision  (0 ms)  [REQ-24 compatibility approval caps decision]
PASS  PolicyTests.ComputerAllow_GrantsOnlyOnThatComputer  (0 ms)  [REQ-23.1]
PASS  PolicyTests.DenyWrite_DowngradesToReadOnly  (0 ms)  [REQ-23.7]
PASS  PolicyTests.DepartmentAllow_Grants  (1 ms)  [REQ-23.4]
PASS  PolicyTests.DisabledComputerAccount_Denied  (0 ms)  [Section 6 AD computer account status]
PASS  PolicyTests.DisabledRule_IsIgnored  (0 ms)
PASS  PolicyTests.EmptyGuidIsNotAValidIdentity  (0 ms)  [REQ-23.13 stable identifiers]
PASS  PolicyTests.ExplicitDeny_BeatsAnyNumberOfAllows  (0 ms)  [REQ-23.12 explicit deny precedence]
PASS  PolicyTests.GroupAllow_GrantsOnlyToMembers  (0 ms)  [REQ-23.3]
PASS  PolicyTests.GroupOptions_RejectSharedGroupsAndBlankNames  (2 ms)  [Section 6 configurable groups]
PASS  PolicyTests.InsufficientEndpointTrust_Denied  (0 ms)  [REQ-24 untrusted denied]
PASS  PolicyTests.MachineNotInAuthorizedGroup_Denied  (0 ms)  [Scenario D / AT-08 removed from authorized group]
PASS  PolicyTests.MachineRecordForDifferentComputer_Denied  (0 ms)
PASS  PolicyTests.MalformedRule_FailsClosed  (0 ms)
PASS  PolicyTests.NoRules_Denies  (0 ms)  [REQ-23.11 deny-by-default]
PASS  PolicyTests.OlderKeyVersion_DeniedAndFlaggedAsPossibleClone  (0 ms)  [REQ-26 key-version validation / T34.15 metadata rollback]
PASS  PolicyTests.OwnSessionDoesNotCountAgainstConcurrencyLimit  (0 ms)
PASS  PolicyTests.OwnedByRequestingUser_MatchesOnlyOwner  (0 ms)  [REQ-23.6 device ownership]
PASS  PolicyTests.RevokedDevice_Denied  (0 ms)  [T34.02 USB revocation]
PASS  PolicyTests.RevokedMachine_Denied  (0 ms)  [T34.03 machine revocation]
PASS  PolicyTests.RuleForOtherUser_DoesNotGrant  (0 ms)  [REQ-23.2]
PASS  PolicyTests.SecondConcurrentSessionOnOtherMachine_DeniedAsSuspectedClone  (0 ms)  [T34.08 duplicate USB identities]
PASS  PolicyTests.SpecificDeviceRule_MatchesOnlyThatDevice  (0 ms)  [REQ-23.5]
PASS  PolicyTests.SuspendedOrUnregisteredDevice_Denied  (0 ms)
PASS  PolicyTests.TemporaryAccess_RespectsWindowAndCapsDecision  (0 ms)  [REQ-23.9 temporary access]
PASS  PolicyTests.UnregisteredMachine_DeniedEvenWithValidUserRule  (0 ms)  [Scenario C / AT-05 unknown machine claiming the domain]
PASS  PolicyTests.UserAllow_Grants  (0 ms)  [REQ-23.2]
PASS  ReadinessAndGenerationTests.AllMessagesAreBilingual  (3 ms)  [ADR-0006: every message has Arabic and English]
PASS  ReadinessAndGenerationTests.CertificateExpiry_FailsWhenExpired_WarnsWhenClose  (2 ms)
PASS  ReadinessAndGenerationTests.FirmwareTpmDisabled_NeedsActionWithBiosHint  (0 ms)
PASS  ReadinessAndGenerationTests.FullyPreparedMachine_IsReady  (0 ms)  [ADR-0006 built-in readiness]
PASS  ReadinessAndGenerationTests.Generation_CommittedAndPendingAllowed  (0 ms)  [EncryptionDesign §3.5 rollback detection]
PASS  ReadinessAndGenerationTests.Generation_InconsistentServerStateThrows  (0 ms)
PASS  ReadinessAndGenerationTests.Generation_OlderIsRollback_NewerIsForgery  (0 ms)  [T34.15 metadata rollback / THREAT 3 cloning]
PASS  ReadinessAndGenerationTests.Tpm12_Fails  (0 ms)
PASS  ReadinessAndGenerationTests.UnknownFacts_NeedAction_ExceptSecureBootWhichOnlyWarns  (0 ms)
PASS  ReadinessAndGenerationTests.Windows10_IsWarningNotFail  (0 ms)  [Section 31: Windows 10 only with ESU/LTSC]
PASS  SessionTests.ActivateWithExpiredLease_Throws  (1 ms)
PASS  SessionTests.ConcurrentTerminations_RunShutdownOnce  (13 ms)
PASS  SessionTests.ExpiredLease_BlocksAccessImmediately_ThenShutsDownInOrder  (3 ms)  [T34.05 expired authorization lease]
PASS  SessionTests.FailingFlush_ForcesAndStillZeroizes  (2 ms)  [T34.16 full disk (logic only: failing flush)]
PASS  SessionTests.HungFlush_IsForcedAfterDeadline  (1005 ms)  [REQ-22.18 bounded shutdown]
PASS  SessionTests.Lock_BlockMode_RefusesAccessUntilUnlock  (2 ms)  [REQ-22.8 configurable lock behaviour]
PASS  SessionTests.Lock_BlockMode_UnlockAfterExpiryTerminates  (1 ms)  [REQ-22.8 lock + expiry]
PASS  SessionTests.Lock_DefaultTerminates  (1 ms)  [T34.11 workstation lock (default)]
PASS  SessionTests.Logoff_Terminates  (1 ms)  [T34.11 user logoff]
PASS  SessionTests.NetworkLoss_DoesNotExtendLease  (1 ms)  [T34.01 network disconnection during session]
PASS  SessionTests.NoLeaseEverReceived_NoAccess  (0 ms)  [Scenario F / AT-10 server unavailable]
PASS  SessionTests.RenewalArrivingAfterExpiry_DoesNotReviveSession  (1 ms)  [REQ-22.16 no silent extension of expired authorization]
PASS  SessionTests.RenewalWithReducedRights_TakesEffectImmediately  (0 ms)  [T34.04 user permission revocation during session]
PASS  SessionTests.Renewal_KeepsSessionAlivePastFirstLease  (2 ms)  [REQ-22.3 periodic reauthorization]
PASS  SessionTests.SensitiveBuffer_ZeroesOnDisposeAndSource  (2 ms)  [REQ-22.15 no persistent plaintext key caching]
PASS  SessionTests.ServerDenial_Terminates  (2 ms)  [T34.02 / T34.03 / T34.04 revocation during session]
PASS  SessionTests.ServiceStopping_Terminates  (1 ms)  [T34.10 Windows Service termination (graceful stop)]
PASS  SessionTests.Suspend_TerminatesAndZeroizes_ResumeCannotRevive  (1 ms)  [T34.12 sleep and hibernation]
PASS  TrustTests.DefaultPolicyIsStrict  (0 ms)  [REQ-24 STRICT default]
PASS  TrustTests.ExpiredCertificate_IsUntrusted  (1 ms)  [Scenario G expired certificate]
PASS  TrustTests.ExpiredOrOverlongOrMisboundApproval_IsUntrusted  (2 ms)  [REQ-24 time-limited approval]
PASS  TrustTests.FullEvidence_IsStrict  (0 ms)  [REQ-24 STRICT]
PASS  TrustTests.InvalidChain_IsUntrusted  (0 ms)  [Scenario G / AT-06 no valid certificate]
PASS  TrustTests.RevokedCertificate_IsUntrusted  (0 ms)  [Scenario G / AT-07 revoked certificate]
PASS  TrustTests.SecureBoot_OnlyVerifiedBadFails  (0 ms)  [REQ-24 Secure Boot where verifiable]
PASS  TrustTests.SoftwareKeyWithApproval_AcceptedWhenPolicyAllowsCompatibility  (0 ms)  [REQ-24 COMPATIBILITY]
PASS  TrustTests.SoftwareKeyWithApproval_IsCompatibility_ButRefusedUnderStrictPolicy  (0 ms)  [REQ-24 no silent downgrade]
PASS  TrustTests.SoftwareKeyWithoutApproval_IsUntrusted  (0 ms)  [REQ-24 COMPATIBILITY needs explicit approval]
PASS  TrustTests.TpmKeyWithoutVerifiedAttestation_IsNotStrict  (0 ms)  [REQ-24 TPM attestation required]
PASS  TrustTests.UnknownRevocationStatus_IsUntrusted  (0 ms)  [T34.20 revocation infrastructure failure fails closed]
PASS  TrustTests.UnpatchedOs_IsUntrustedEvenWithApproval  (0 ms)  [REQ-24 / REQ-31 unpatched OS rejected]

Total: 87  Passed: 87  Failed: 0  Time: 1126 ms
```

Encryption test output:

```
PASS  DeviceHeaderTests.EveryByteOfHeader_IsAuthenticated  (9 ms)  [Section 7 / AT-14: tampered header detected]
PASS  DeviceHeaderTests.ForeignOrTruncatedData_IsRejected  (0 ms)
PASS  DeviceHeaderTests.InitializingDevice_IsRefusedForUse  (0 ms)  [Section 7 / AT-15: incomplete initialization refused]
PASS  DeviceHeaderTests.Peek_ReturnsIdAndKeyVersionWithoutKey  (0 ms)  [Section 9 step 4: lookup before authentication]
PASS  DeviceHeaderTests.SerializeAndVerify_RoundTrips  (1 ms)  [Section 7: header round trip]
PASS  DeviceHeaderTests.WrongKey_IsDetected  (0 ms)  [Section 7: wrong key]
PASS  EncryptedFileTests.AnyFlippedBit_IsDetected  (13 ms)  [Section 7 / AT-14: modified encrypted data detected]
PASS  EncryptedFileTests.AppendAtExactChunkBoundary_RoundTrips  (2 ms)  [Section 7: growing a file at an exact chunk boundary]
PASS  EncryptedFileTests.AppendedChunk_IsDetected  (0 ms)  [Format: appended data]
PASS  EncryptedFileTests.ChangedFileId_IsDetected  (0 ms)  [Section 7: file ID in header tampered]
PASS  EncryptedFileTests.ChunkFromAnotherFile_IsDetected  (0 ms)  [Format: chunk moved from another file]
PASS  EncryptedFileTests.Ciphertext_DoesNotContainPlaintext  (3 ms)  [Section 7: ciphertext does not contain plaintext]
PASS  EncryptedFileTests.RandomAccessReadsAndWrites_MatchReferenceModel  (57 ms)  [Section 7: random access]
PASS  EncryptedFileTests.RewritingSameData_UsesFreshNonce  (0 ms)  [Section 7: nonce uniqueness]
PASS  EncryptedFileTests.RoundTrip_VariousSizes  (3 ms)  [PoC: real encryption and decryption]
PASS  EncryptedFileTests.SamePlaintextInTwoFiles_GivesDifferentCiphertext  (0 ms)  [Key separation: same DEK, different files]
PASS  EncryptedFileTests.ShortDek_IsRejected  (0 ms)
PASS  EncryptedFileTests.SwappedChunks_AreDetected  (0 ms)  [Format: chunk reordering]
      32 MiB in memory: encrypt 1542 MiB/s, decrypt 1525 MiB/s (Linux container, 2 vCPU)
PASS  EncryptedFileTests.Throughput_Informational  (65 ms)  [Section 33 (informational only, not representative hardware)]
PASS  EncryptedFileTests.TruncationAtChunkBoundary_IsDetected  (1 ms)  [Format: truncation detection (addition to Cryptomator scheme)]
PASS  EncryptedFileTests.TruncationInsideChunk_IsDetected  (1 ms)  [Format: truncation inside a chunk]
PASS  EncryptedFileTests.TruncationToHeaderOnly_IsDetected  (0 ms)  [Format: truncation to nothing]
PASS  EncryptedFileTests.WrongKey_IsDetected  (0 ms)  [Section 7: incorrect encryption key]

Total: 23  Passed: 23  Failed: 0  Time: 166 ms
```

### TR-0002 — Phase 1 unit tests (after reconciling with sections 1–21)

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-21 13:12 |
| Commit | Not under version control yet (snapshot) |
| Environment | Ubuntu 24.04 x86_64 (Linux container), .NET SDK 10.0.116 from the Ubuntu archive |
| Command | `dotnet build -c Release` then `dotnet run --project tests/UnitTests/SARC.USB.Security.Core.Tests -c Release --no-build` |
| Build | 0 errors, 0 warnings (warnings are errors) |
| Result | **77 passed, 0 failed**, exit code 0 |
| Scope | Unit tests of platform-independent logic only. **No Windows, AD, TPM, USB, SQL or network involved.** |

New since TR-0001: AD account / authorized-group checks, split certificate checks (chain, validity period, revocation;
unknown revocation denies), configurable group options, server-unavailable test.
Mutation check: removing the group check and accepting unknown revocation were each caught by a failing test, then reverted.

**Not executed in this run:** `infrastructure/SQLServer/001_InitialSchema.sql` (no SQL Server available) and the
PowerShell readiness scripts (no Windows available). Both are untested.

Build output:

```
    0 Error(s)
    0 Warning(s)
Build succeeded.
```

Test output (verbatim):

```
PASS  LeaseTests.AcceptedResponse_IsSingleUse  (31 ms)  [REQ-22.14 no reusable tokens]
PASS  LeaseTests.AllZeroNonce_IsRejected  (1 ms)
PASS  LeaseTests.DefaultTimings_Are30sHeartbeatAnd60sLease  (0 ms)  [REQ-22 defaults]
PASS  LeaseTests.HappyPath_LeaseExpiresAfterConfiguredDurationOnMonotonicClock  (0 ms)  [REQ-22.2 short-lived lease]
PASS  LeaseTests.LeaseForAnotherComputer_IsRejected  (0 ms)
PASS  LeaseTests.LeaseFromUntrustedKey_FailsSignature  (0 ms)
PASS  LeaseTests.LeaseIsCappedByTemporaryAccessWindow  (0 ms)  [REQ-23.9 temporary access caps lease]
PASS  LeaseTests.LeaseLifetimeIgnoresWallClock  (0 ms)  [T34.07 local clock manipulation]
PASS  LeaseTests.ReplayedLeaseResponse_IsRejectedByClient  (0 ms)  [REQ-22.13 token replay]
PASS  LeaseTests.ReplayedRequest_IsRejectedByServer  (1 ms)  [T34.06 replayed authorization requests]
PASS  LeaseTests.RequestWithOldSequenceButNewNonce_IsRejected  (0 ms)  [T34.06 replayed authorization requests]
PASS  LeaseTests.ResponseArrivingAfterValidity_IsRejected  (0 ms)  [REQ-22 no silent extension]
PASS  LeaseTests.ResponseToSupersededRequest_IsRejected  (0 ms)
PASS  LeaseTests.SequentialHeartbeats_AllAccepted  (3 ms)
PASS  LeaseTests.ServerRefusesWhenDecisionDenies  (0 ms)
PASS  LeaseTests.TamperedLease_FailsSignature  (0 ms)
PASS  LeaseTests.UnsafeTimingConfigurations_AreRejected  (1 ms)
PASS  LeaseTests.ValidityCountsFromRequestSendTime  (0 ms)  [REQ-22 network delay cannot lengthen lease]
PASS  PolicyTests.AllowReadOnly_GrantsReadOnly  (4 ms)  [REQ-23.7]
PASS  PolicyTests.CompatibilityExpiry_CapsDecision  (0 ms)  [REQ-24 compatibility approval caps decision]
PASS  PolicyTests.ComputerAllow_GrantsOnlyOnThatComputer  (0 ms)  [REQ-23.1]
PASS  PolicyTests.DenyWrite_DowngradesToReadOnly  (0 ms)  [REQ-23.7]
PASS  PolicyTests.DepartmentAllow_Grants  (1 ms)  [REQ-23.4]
PASS  PolicyTests.DisabledComputerAccount_Denied  (0 ms)  [Section 6 AD computer account status]
PASS  PolicyTests.DisabledRule_IsIgnored  (0 ms)
PASS  PolicyTests.EmptyGuidIsNotAValidIdentity  (0 ms)  [REQ-23.13 stable identifiers]
PASS  PolicyTests.ExplicitDeny_BeatsAnyNumberOfAllows  (0 ms)  [REQ-23.12 explicit deny precedence]
PASS  PolicyTests.GroupAllow_GrantsOnlyToMembers  (0 ms)  [REQ-23.3]
PASS  PolicyTests.GroupOptions_RejectSharedGroupsAndBlankNames  (2 ms)  [Section 6 configurable groups]
PASS  PolicyTests.InsufficientEndpointTrust_Denied  (0 ms)  [REQ-24 untrusted denied]
PASS  PolicyTests.MachineNotInAuthorizedGroup_Denied  (0 ms)  [Scenario D / AT-08 removed from authorized group]
PASS  PolicyTests.MachineRecordForDifferentComputer_Denied  (0 ms)
PASS  PolicyTests.MalformedRule_FailsClosed  (0 ms)
PASS  PolicyTests.NoRules_Denies  (0 ms)  [REQ-23.11 deny-by-default]
PASS  PolicyTests.OlderKeyVersion_DeniedAndFlaggedAsPossibleClone  (0 ms)  [REQ-26 key-version validation / T34.15 metadata rollback]
PASS  PolicyTests.OwnSessionDoesNotCountAgainstConcurrencyLimit  (0 ms)
PASS  PolicyTests.OwnedByRequestingUser_MatchesOnlyOwner  (0 ms)  [REQ-23.6 device ownership]
PASS  PolicyTests.RevokedDevice_Denied  (0 ms)  [T34.02 USB revocation]
PASS  PolicyTests.RevokedMachine_Denied  (0 ms)  [T34.03 machine revocation]
PASS  PolicyTests.RuleForOtherUser_DoesNotGrant  (0 ms)  [REQ-23.2]
PASS  PolicyTests.SecondConcurrentSessionOnOtherMachine_DeniedAsSuspectedClone  (0 ms)  [T34.08 duplicate USB identities]
PASS  PolicyTests.SpecificDeviceRule_MatchesOnlyThatDevice  (0 ms)  [REQ-23.5]
PASS  PolicyTests.SuspendedOrUnregisteredDevice_Denied  (0 ms)
PASS  PolicyTests.TemporaryAccess_RespectsWindowAndCapsDecision  (0 ms)  [REQ-23.9 temporary access]
PASS  PolicyTests.UnregisteredMachine_DeniedEvenWithValidUserRule  (0 ms)  [Scenario C / AT-05 unknown machine claiming the domain]
PASS  PolicyTests.UserAllow_Grants  (0 ms)  [REQ-23.2]
PASS  SessionTests.ActivateWithExpiredLease_Throws  (5 ms)
PASS  SessionTests.ConcurrentTerminations_RunShutdownOnce  (17 ms)
PASS  SessionTests.ExpiredLease_BlocksAccessImmediately_ThenShutsDownInOrder  (2 ms)  [T34.05 expired authorization lease]
PASS  SessionTests.FailingFlush_ForcesAndStillZeroizes  (1 ms)  [T34.16 full disk (logic only: failing flush)]
PASS  SessionTests.HungFlush_IsForcedAfterDeadline  (1004 ms)  [REQ-22.18 bounded shutdown]
PASS  SessionTests.Lock_BlockMode_RefusesAccessUntilUnlock  (1 ms)  [REQ-22.8 configurable lock behaviour]
PASS  SessionTests.Lock_BlockMode_UnlockAfterExpiryTerminates  (1 ms)  [REQ-22.8 lock + expiry]
PASS  SessionTests.Lock_DefaultTerminates  (1 ms)  [T34.11 workstation lock (default)]
PASS  SessionTests.Logoff_Terminates  (0 ms)  [T34.11 user logoff]
PASS  SessionTests.NetworkLoss_DoesNotExtendLease  (0 ms)  [T34.01 network disconnection during session]
PASS  SessionTests.NoLeaseEverReceived_NoAccess  (0 ms)  [Scenario F / AT-10 server unavailable]
PASS  SessionTests.RenewalArrivingAfterExpiry_DoesNotReviveSession  (1 ms)  [REQ-22.16 no silent extension of expired authorization]
PASS  SessionTests.RenewalWithReducedRights_TakesEffectImmediately  (0 ms)  [T34.04 user permission revocation during session]
PASS  SessionTests.Renewal_KeepsSessionAlivePastFirstLease  (1 ms)  [REQ-22.3 periodic reauthorization]
PASS  SessionTests.SensitiveBuffer_ZeroesOnDisposeAndSource  (1 ms)  [REQ-22.15 no persistent plaintext key caching]
PASS  SessionTests.ServerDenial_Terminates  (1 ms)  [T34.02 / T34.03 / T34.04 revocation during session]
PASS  SessionTests.ServiceStopping_Terminates  (0 ms)  [T34.10 Windows Service termination (graceful stop)]
PASS  SessionTests.Suspend_TerminatesAndZeroizes_ResumeCannotRevive  (1 ms)  [T34.12 sleep and hibernation]
PASS  TrustTests.DefaultPolicyIsStrict  (0 ms)  [REQ-24 STRICT default]
PASS  TrustTests.ExpiredCertificate_IsUntrusted  (0 ms)  [Scenario G expired certificate]
PASS  TrustTests.ExpiredOrOverlongOrMisboundApproval_IsUntrusted  (1 ms)  [REQ-24 time-limited approval]
PASS  TrustTests.FullEvidence_IsStrict  (0 ms)  [REQ-24 STRICT]
PASS  TrustTests.InvalidChain_IsUntrusted  (0 ms)  [Scenario G / AT-06 no valid certificate]
PASS  TrustTests.RevokedCertificate_IsUntrusted  (0 ms)  [Scenario G / AT-07 revoked certificate]
PASS  TrustTests.SecureBoot_OnlyVerifiedBadFails  (0 ms)  [REQ-24 Secure Boot where verifiable]
PASS  TrustTests.SoftwareKeyWithApproval_AcceptedWhenPolicyAllowsCompatibility  (0 ms)  [REQ-24 COMPATIBILITY]
PASS  TrustTests.SoftwareKeyWithApproval_IsCompatibility_ButRefusedUnderStrictPolicy  (0 ms)  [REQ-24 no silent downgrade]
PASS  TrustTests.SoftwareKeyWithoutApproval_IsUntrusted  (0 ms)  [REQ-24 COMPATIBILITY needs explicit approval]
PASS  TrustTests.TpmKeyWithoutVerifiedAttestation_IsNotStrict  (0 ms)  [REQ-24 TPM attestation required]
PASS  TrustTests.UnknownRevocationStatus_IsUntrusted  (0 ms)  [T34.20 revocation infrastructure failure fails closed]
PASS  TrustTests.UnpatchedOs_IsUntrustedEvenWithApproval  (0 ms)  [REQ-24 / REQ-31 unpatched OS rejected]

Total: 77  Passed: 77  Failed: 0  Time: 1117 ms
```

### TR-0001 — Phase 0 unit tests

2026-12-21 12:12 UTC, same environment: 68 passed, 0 failed. Four mutations injected; the one not caught led to
`AcceptedResponse_IsSingleUse` being added.

## 2. Section 19 acceptance tests

Need real lab infrastructure. Unit-level logic evidence per test is listed in REQUIREMENTS.md ("Section 2 scenarios and section 19 acceptance tests").

| ID | Test | Actual result | Evidence | Status |
|---|---|---|---|---|
| AT-01 | Authorized domain workstation unlocks | — | — | **Not Run** |
| AT-02 | Personal Windows PC cannot unlock | — | — | **Not Run** |
| AT-03 | Copied client on personal PC gives no access | — | — | **Not Run** |
| AT-04 | Hostname change does not bypass | — | — | **Not Run** |
| AT-05 | Spoofed domain name does not bypass | — | — | **Not Run** |
| AT-06 | No valid machine certificate: denied | — | — | **Not Run** |
| AT-07 | Revoked machine certificate: denied | — | — | **Not Run** |
| AT-08 | Removed from authorized AD group: denied | — | — | **Not Run** |
| AT-09 | Revoked USB: denied | — | — | **Not Run** |
| AT-10 | Authorization server unavailable: denied | — | — | **Not Run** |
| AT-11 | No password-only fallback | — | — | **Not Run** |
| AT-12 | Recovery needs two administrators | — | — | **Not Run** |
| AT-13 | Recovery fully audited | — | — | **Not Run** |
| AT-14 | Metadata tampering detected | — | Unit level: TR-0003 header and chunk tamper tests | **Not Run** |
| AT-15 | Removal mid-encryption not marked successful | — | — | **Not Run** |
| AT-16 | KMS compromised/unavailable: no insecure fallback | — | — | **Not Run** |

## 3. Section 34 acceptance-test register

Acceptance tests need real infrastructure (section 34, 36). Unit tests are listed as supporting evidence
for the logic only; **they do not count as acceptance-test passes.**

| ID | Test | Preconditions | Procedure | Expected | Unit-level logic evidence (TR-0002) | Status |
|---|---|---|---|---|---|---|
| T34.01 | Network disconnection during an active session | Real Windows lab per §3 | — | — | NetworkLoss_DoesNotExtendLease | **Not Run** |
| T34.02 | USB revocation during an active session | Real Windows lab per §3 | — | — | RevokedDevice_Denied, ServerDenial_Terminates | **Not Run** |
| T34.03 | Machine revocation during an active session | Real Windows lab per §3 | — | — | RevokedMachine_Denied, ServerDenial_Terminates | **Not Run** |
| T34.04 | User permission revocation during an active session | Real Windows lab per §3 | — | — | RenewalWithReducedRights_TakesEffectImmediately, ServerDenial_Terminates | **Not Run** |
| T34.05 | Expired authorization leases | Real Windows lab per §3 | — | — | ExpiredLease_BlocksAccessImmediately_ThenShutsDownInOrder | **Not Run** |
| T34.06 | Replayed authorization requests | Real Windows lab per §3 | — | — | ReplayedRequest_IsRejectedByServer, RequestWithOldSequenceButNewNonce_IsRejected | **Not Run** |
| T34.07 | Local clock manipulation | Real Windows lab per §3 | — | — | LeaseLifetimeIgnoresWallClock | **Not Run** |
| T34.08 | Duplicate USB identities | Real Windows lab per §3 | — | — | SecondConcurrentSessionOnOtherMachine_DeniedAsSuspectedClone | **Not Run** |
| T34.09 | Unauthorized IPC requests | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.10 | Windows Service termination | Real Windows lab per §3 | — | — | ServiceStopping_Terminates (graceful stop only; kill path untested) | **Not Run** |
| T34.11 | User logoff and workstation lock | Real Windows lab per §3 | — | — | Logoff_Terminates, Lock_DefaultTerminates, Lock_BlockMode_* | **Not Run** |
| T34.12 | Sleep and hibernation | Real Windows lab per §3 | — | — | Suspend_TerminatesAndZeroizes_ResumeCannotRevive | **Not Run** |
| T34.13 | Interrupted key rotation | Real Windows lab per §3 | — | — | — (blocked, ADR-0002) | **Not Run** |
| T34.14 | Corrupted authentication tags | Real Windows lab per §3 | — | — | — (blocked, ADR-0002) | **Not Run** |
| T34.15 | Metadata rollback | Real Windows lab per §3 | — | — | OlderKeyVersion_DeniedAndFlaggedAsPossibleClone (server check only) | **Not Run** |
| T34.16 | Full disk conditions | Real Windows lab per §3 | — | — | FailingFlush_ForcesAndStillZeroizes (simulated flush error only) | **Not Run** |
| T34.17 | Unexpected power failure | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.18 | Unauthorized administrative recovery | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.19 | Certificate renewal | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.20 | Certificate revocation infrastructure failure | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.21 | Unauthorized application updates | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.22 | Database backup restoration | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.23 | Central key-management restoration | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.24 | High availability failover | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.25 | Arabic RTL interface | Real Windows lab per §3 | — | — | — | **Not Run** |
| T34.26 | Operation without employee local administrator privileges | Real Windows lab per §3 | — | — | — | **Not Run** |

Actual result and evidence columns stay empty until a test is run in the lab.

## 4. Lab requirements for acceptance tests (to be detailed in Phase 1)

Isolated AD domain with AD CS (key attestation templates), Windows 10 LTSC/ESU and Windows 11 workstations
with TPM 2.0 and at least one without, SQL Server, two authorization-API instances behind a load balancer,
physical USB drives of several makes, network fault injection, power-cut capable test hardware.
