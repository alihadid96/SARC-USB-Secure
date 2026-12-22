# Changelog

## [0.6.0] — 2026-12-22 — Only SARC drives

### Added
- Decision: on SARC workstations only SARC-encrypted USB drives may be used.
- Service blocks every other USB storage volume within 1 s (lock, dismount, remove drive letter), including USB
  hard disks that Windows reports as fixed disks (bus-type check). Event IDs 1004 (blocked), 1005 (audit only), 1006 (mode).
- `UsbEnforcement` setting: `SarcOnly` (default) or `AuditOnly` for pilots; unknown values fall back to `SarcOnly`.
- Readiness check `usbpolicy`: verifies the Windows "Deny all access" removable-storage policy.
- Client: "blocked" status and banner (Arabic/English).
- `docs/GroupPolicy-USB.ar.md` (included in the Windows package).

## [0.5.0] — 2026-12-22 — Central Security API

### Added
- `SarcUsbServer.exe`: ASP.NET Core (shared framework, no NuGet), HTTPS only, TLS 1.2/1.3, client certificate
  required at the handshake and validated against the pinned SARC CA (Windows trust store not used); revocation
  checked with unknown ⇒ refuse; TPM attestation via issuance-policy OIDs (weak "user credentials" mode not accepted).
- `POST /v1/lease`: certificate → registered computer → AD state → user → device → policy → replay guard →
  signed lease; session binding (no takeover from another machine); every decision in AccessLogs.
- Production lease-signing key: non-exportable ECDSA P-256 machine key in the Windows key store; `--export-public-key`.
- Fail-closed placeholders for AD and Kerberos (next step).
- `LeaseRequestWire` / `SignedLeaseWire` JSON formats; repository over SQLite; shared (owner-less) USB devices.
- 15 end-to-end tests over real mutual TLS, run on Linux and Windows.

## [0.4.0] — 2026-12-22 — First Windows applications

### Added
- `SarcUsbService.exe` (Windows Service): removable-drive detection, SARC drive identification, readiness check
  every 6 h, structured event-log entries, named pipe with ACL (SYSTEM/Administrators full, interactive users
  read/write, network denied, first-instance protection). Status only; no unlock path.
- `SarcUsbSecure.exe` (WPF client): Arabic default with RTL, English toggle, connected drives, computer readiness
  with fixes, falls back to a local check when the service is absent. Encrypt/unlock buttons disabled with explanation.
- `SARC.USB.Ipc` protocol (length-prefixed JSON, 256 KiB limit, unknown requests refused) and `VolumeInspector`.
- CI: Windows smoke test (install service, query pipe, start client, screenshot) and downloadable self-contained build.
- `docs/INSTALL-TEST.ar.md`.

## [0.3.1] — 2026-12-22 — First Windows run

### Added
- Public repository and GitHub Actions build on Windows Server 2025 and Ubuntu (no secrets used).
- Windows platform test project (runs the real readiness probe on Windows).

### Fixed (found by the first Windows run)
- Windows Server was reported as Windows 11; server editions are now detected and flagged.
- Throughput output showed a hard-coded platform label.

## [0.3.0] — 2026-12-22 — No database server

### Changed
- **SQL Server replaced by embedded SQLite** (ADR-0007): one database file, nothing to install, uses Windows'
  built-in winsqlite3.dll. All section 13 rules enforced in the database. High availability reduced to one active server.
- Core: `IReplayGuard` interface; `LeaseIssuer` takes any guard; lease sequences moved into the guard.

### Added
- `SARC.USB.Data`: SQLite binding (no NuGet), schema v1 with automatic migration, `SqliteReplayGuard`
  (replay state survives restarts; sequences kept after session end). 11 tests on real database files.

### Removed
- `infrastructure/SQLServer/001_InitialSchema.sql` (superseded by `src/SARC.USB.Data/Schema/001_Initial.sql`).

## [0.2.0] — 2026-12-22 — Phase 2 proof of concept started

### Decided
- ADR-0002 accepted (custom chunked AES-256-GCM format + WinFsp).
- ADR-0005: fully open source (GPL-3.0-or-later), no paid components. No HSM; code signing via SARC AD CS;
  volunteer/academic review replaces paid review and remains a release blocker.
- ADR-0006: readiness check built into the product; PowerShell scripts removed.
- KEK custody: project owner + sealed copy with management; must transfer on role change.

### Added
- `SARC.USB.Encryption`: authenticated device header, chunked AES-256-GCM files with random-access read/write,
  truncation/append/reorder/cross-file/wrong-key detection, HKDF key separation. 23 tests.
- `DeviceGenerationPolicy` (server-side rollback detection) and `ReadinessEvaluator` (Arabic/English checklist) in Core.
- `SARC.USB.Platform.Windows.WindowsReadinessProbe` (TPM, PCP, domain, Secure Boot, OS, certificates) — not yet run on Windows.
- `LICENSE` (GPL-3.0).

## [0.1.0] — 2026-12-21 — Phase 1 (Discovery & Architecture)

### Changed
- Reconciled with specification sections 1–21. Renamed to the section 17 structure
  (`SARC.USB.Security.Core`, `tests/UnitTests/...`). Roadmap re-aligned to the seven phases of section 18.
- ADR-0002 revised: BitLocker To Go, VeraCrypt and Cryptomator Hub rejected against sections 3, 4, 11;
  custom chunked AES-256-GCM format on CNG + WinFsp **proposed**, awaiting approval.
- Endpoint evidence now checks certificate chain, validity period and revocation separately; unknown revocation denies.

### Added
- AD computer-account and authorized-group checks; configurable group options (section 6).
- 9 tests (77 total) for scenarios C, D, F, G and acceptance tests 5–8 and 10.
- Section 21 design documents: encryption design, key management, TPM/certificates, AD integration, infrastructure,
  20-threat model, limitations.
- Draft SQL Server schema (17 tables, two-person recovery enforced by constraint, append-only audit). Not executed.
- Read-only PowerShell readiness scripts (workstation, domain). Not yet run.
- Arabic decision brief for SARC IT administration.

## [0.0.1] — 2026-12-21 — Phase 0

### Added
- `SARC.SecureUsb.Core` library (.NET 10, no third-party dependencies):
  deny-by-default policy evaluator with explicit-deny precedence, read-only/read-write, temporary access,
  device ownership and concurrent-session (clone) checks; STRICT/COMPATIBILITY/UNTRUSTED endpoint trust
  evaluation; signed short-lived leases with nonce/sequence replay protection and monotonic expiry;
  continuous-authorization session controller with bounded shutdown; zeroizing key buffer.
- 68 unit tests in a temporary dependency-free runner (ADR-0004).
- Project documents, ADR-0001 … ADR-0004, requirements traceability matrix.

### Blocked
- Encryption engine and key lifecycle: architectural conflict documented in ADR-0002, awaiting approval.
