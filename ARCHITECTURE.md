# Architecture — SARC USB Secure

Status: **accepted 2026-12-22; Phase 2 PoC in progress.** Components marked *(planned)* do not exist yet.
Detail documents: [EncryptionDesign](docs/EncryptionDesign.md) · [KeyManagement](docs/KeyManagement.md) ·
[CertificateConfiguration](docs/CertificateConfiguration.md) · [ActiveDirectoryIntegration](docs/ActiveDirectoryIntegration.md) ·
[InfrastructureRequirements](docs/InfrastructureRequirements.md) · [Database schema](src/SARC.USB.Data/Schema/001_Initial.sql) (SQLite, ADR-0007).

## 1. Final recommended architecture

```
 Workstation (sarc.local, TPM 2.0)                          Central (redundant)
 ┌──────────────────────────────────────────┐              ┌─────────────────────────────────────┐
 │ SARC.USB.Client  (WPF, AR/EN, RTL)       │              │ SARC.USB.Security.API     (planned) │
 │  user session, no secrets                │              │  mTLS + Kerberos                    │
 │         │ named pipe, strict ACL         │   TLS 1.3    │  cert chain / expiry / revocation   │
 │         ▼                                │   mTLS       │  AD: account, group (objectGUID)    │
 │ SARC.USB.WindowsService  (planned)       ├─────────────►│  policy, trust, leases, replay [Core│
 │  USB detection, session control  [Core]  │  heartbeat   │  audit                              │
 │  TPM key-release key (PCP)               │◄─────────────┤         │ mTLS, firewall           │
 │  WinFsp filesystem host                  │ signed lease │         ▼                           │
 │   └ SARC.USB.Encryption (PoC, ADR-0002)  │ + machine-   │ SARC.USB.KeyManagement (separate    │
 │       AES-256-GCM chunks (CNG)           │ bound DEK    │  server; HSM or non-exportable KSP) │
 │         ▼                                │              ├─────────────────────────────────────┤
 │ USB (exFAT): header + ciphertext only    │              │ SQLite file · AD DS · AD CS (+OCSP) │
 └──────────────────────────────────────────┘              │ SARC.USB.AdminDashboard · Recovery  │
                                                           └─────────────────────────────────────┘
```

`[Core]` = `src/SARC.USB.Security.Core` (87 tests). The encryption engine core (`src/SARC.USB.Encryption`, 23 tests) is implemented as a proof of concept.

## 2. Unlock workflow (section 9) → component mapping

| Step | Component | Status |
|---|---|---|
| 1–3 Insert, detect, identify | WindowsService (device notifications), header read | Planned |
| 4 Check metadata | Encryption `DeviceHeader.PeekUnauthenticated` | Tested |
| 5 Auth request | Core `LeaseClient.CreateRequest` | Tested |
| 6–8 mTLS, chain, revocation | API + Core `EndpointTrustEvaluator` (fail closed on unknown revocation) | Logic tested |
| 9–10 AD account, group | API AD lookup + Core `MachineRecord` checks | Logic tested |
| 11–13 USB registration, revoked/suspended, policy | Core `AccessPolicyEvaluator` | Tested |
| 14 Key authorization | KeyManagement machine-bound release | Planned |
| 15 Short-lived authorization | Core `LeaseIssuer` (signed, ≤ 60 s) | Tested |
| 16 Engine unlocks | Encryption (`DeviceHeader.ParseAndVerify`, `EncryptedFile`) + WinFsp | Engine core tested; WinFsp Planned |
| 17 Session registered | API `USBAccessSessions`, Core `SessionController` | Logic tested |
| 18 Logged | API audit | Planned |

Any failure ⇒ deny. There is no fallback password (section 9).

## 3. Trust boundaries

| Boundary | Rule |
|---|---|
| Employee ↔ service | Employee is not trusted for decisions. IPC authenticates the caller and offers no "unlock with key" command. |
| Workstation ↔ server | Client claims are hints. Identity = mTLS cert + Kerberos, resolved by objectGUID. |
| Workstation clock | Untrusted (ADR-0003). |
| USB contents | Untrusted until the header MAC and chunk tags verify. |
| API ↔ KMS | KMS trusts only the API's certificate; API never sees the KEK. |

## 4. Session rules (implemented in Core)

Heartbeat 30 s, lease 60 s, terminate on expiry / revocation / logoff / lock (default) / suspend / service stop;
block access first, flush ≤ 10 s, force, zeroize. Details: SECURITY.md, ADR-0003.

## 5. Project structure (section 17)

See README.md. Components that are only planned contain a README describing scope and status, not stub code, so
nothing looks implemented when it is not.
