# SARC USB Secure

Enterprise USB encryption with strict domain-only access and central key management for the
Syrian Arab Red Crescent (`sarc.local`).

> **Status: Phase 2 (Security proof of concept) in progress, NOT production-ready.**
> Decisions taken 2026-12-22 ([DECISIONS-REQUIRED.ar.md](docs/DECISIONS-REQUIRED.ar.md)). Authorization core and
> encryption engine core are implemented and unit-tested; nothing has run on Windows yet. See [PROGRESS.md](PROGRESS.md).

## Section 21 deliverables

| # | Deliverable | Document |
|---|---|---|
| 1 | Final recommended architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| 2 | Comparison of USB encryption technologies | [docs/EncryptionDesign.md §1](docs/EncryptionDesign.md) |
| 3 | Recommended encryption engine | [ADR-0002](docs/adr/0002-encryption-engine-conflict.md), [EncryptionDesign §2–3](docs/EncryptionDesign.md) |
| 4 | Key management design | [docs/KeyManagement.md](docs/KeyManagement.md) |
| 5 | TPM and machine certificate design | [docs/CertificateConfiguration.md](docs/CertificateConfiguration.md) |
| 6 | Active Directory integration for `sarc.local` | [docs/ActiveDirectoryIntegration.md](docs/ActiveDirectoryIntegration.md) |
| 7 | Server infrastructure requirements | [docs/InfrastructureRequirements.md](docs/InfrastructureRequirements.md) |
| 8 | Database schema | [src/SARC.USB.Data/Schema/001_Initial.sql](src/SARC.USB.Data/Schema/001_Initial.sql) (embedded SQLite, ADR-0007) |
| 9 | Threat model | [THREAT-MODEL.md](THREAT-MODEL.md) |
| 10 | Project structure | below |
| 11 | Development roadmap | [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) |
| 12 | Security limitations and residual risks | [SECURITY.md §1a](SECURITY.md) |

## Project structure (section 17)

```
src/
  SARC.USB.Security.Core/   IMPLEMENTED: policy, endpoint trust, leases, replay guard, sessions, key buffer
  SARC.USB.Client/          planned (README)      SARC.USB.WindowsService/  planned (README)
  SARC.USB.Encryption/      PoC: device header, chunked AES-256-GCM files (23 tests)
  SARC.USB.Platform.Windows/ built-in readiness probe (compiles, not run on Windows)
  SARC.USB.Data/            embedded SQLite database: schema, migrations, persistent replay guard (11 tests)
  SARC.USB.Security.API/    planned (README)
  SARC.USB.KeyManagement/   planned (README)      SARC.USB.AdminDashboard/  planned (README)
  SARC.USB.Recovery/        planned (README)
infrastructure/
  Discovery/                replaced by the built-in readiness check (README)
  ActiveDirectory/ CertificateServices/ GroupPolicy/ Deployment/ Monitoring/   planned
tests/
  UnitTests/SARC.USB.Security.Core.Tests/        87 tests (temporary runner, ADR-0004)
  EncryptionTests/SARC.USB.Encryption.Tests/      23 tests
  IntegrationTests/SARC.USB.Data.Tests/           11 tests (real SQLite files)
  SecurityTests/ RecoveryTests/ EndToEndTests/   planned
docs/                       section 17 documents + docs/adr/
```

Planned components contain a README only, not stub code, so nothing appears implemented when it is not.

## Build and test

Requires the .NET 10 SDK.

```
dotnet build -c Release
dotnet run --project tests/UnitTests/SARC.USB.Security.Core.Tests -c Release
dotnet run --project tests/EncryptionTests/SARC.USB.Encryption.Tests -c Release
dotnet run --project tests/IntegrationTests/SARC.USB.Data.Tests -c Release
```

Exit code 0 only if every test passes.

## Readiness check

Built into the product (ADR-0006): no separate scan. `WindowsReadinessProbe` reads the machine's state and
`ReadinessEvaluator` shows each result in Arabic and English with a fix.

## Licence

GPL-3.0-or-later (see `LICENSE`, ADR-0005). Never commit keys, credentials or SARC-internal configuration.

## Section 35 documents

[REQUIREMENTS.md](REQUIREMENTS.md) (with traceability matrix) · [ARCHITECTURE.md](ARCHITECTURE.md) ·
[SECURITY.md](SECURITY.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [ASSUMPTIONS.md](ASSUMPTIONS.md) ·
[IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) · [PROGRESS.md](PROGRESS.md) · [TEST-RESULTS.md](TEST-RESULTS.md) ·
[CHANGELOG.md](CHANGELOG.md) · [docs/adr/](docs/adr/)
