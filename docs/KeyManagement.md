# Key Management Design

Status: proposed. Envelope encryption per section 8.

## 1. Key hierarchy

```
KEK (per KEK version)  — inside HSM, or interim non-exportable key on the KMS server. Never leaves it.
 └── wraps → DEK (one per USB, 256-bit random, versioned)
              └── derives → header MAC key, per-file content keys, per-directory keys (EncryptionDesign §3.1)
```

- The **client never receives the KEK** (section 8).
- The **wrapped DEK** is stored in `KeyVersions` in the central SQLite database (ADR-0007). It is *not* stored on the USB
  (the server is always required, so there is nothing to gain and a copy would only add exposure).
- No key in source code, configuration files or plaintext database columns (section 3, rules 3–4).

## 2. Key-release protocol

```
Service                                   Security API                 KMS
  │ mTLS (TPM machine-auth cert) + LeaseRequest(DeviceId, KeyVersion, nonce, seq)
  ├──────────────────────────────────────►│
  │                                       │ validate cert chain, expiry, revocation (fail closed)
  │                                       │ AD: account enabled, in authorized group (by objectGUID)
  │                                       │ device registered / active / not revoked; key version; policy
  │                                       │ replay guard; concurrent-session check
  │                                       ├─ ReleaseDek(DeviceId, KeyVersion, keyReleasePublicKey, sessionId, leaseId) ─►│
  │                                       │                         unwrap DEK with KEK (inside HSM/KSP)
  │                                       │                         re-wrap for the workstation:
  │                                       │                           ephemeral AES-256 key K
  │                                       │                           RSA-OAEP-SHA256(K) to TPM key-release key
  │                                       │                           AES-GCM_K(DEK, AAD = sessionId‖leaseId‖DeviceId‖KeyVersion)
  │                                       │◄─────────────── machine-bound wrapped DEK ────────────────┤
  │◄──── SignedLease + machine-bound wrapped DEK ─┤
  │ TPM decrypts K (private key never leaves the TPM) → AES-GCM decrypts DEK → SensitiveBuffer
```

- The DEK is released **once per session** with the first lease. Later heartbeats renew the lease only.
- The machine-bound package is useless on any other computer: only that machine's TPM can decrypt K.
- The wrapped DEK, the lease and K are never written to disk.

## 3. Where plaintext DEK exists (section 8)

| Place | When | Protection | Residual risk |
|---|---|---|---|
| HSM / KSP boundary on the KMS | during unwrap | hardware or OS key isolation | KMS server compromise (interim mode) |
| KMS process memory | microseconds while re-wrapping | zeroized immediately | memory dump of KMS server |
| Workstation service process memory | whole session | pinned, VirtualLock (planned), zeroized on termination, session ends on suspend | **An authorized workstation compromised by malware or a local admin can read it while unlocked.** |
| Anywhere else | never | — | — |

## 4. KEK protection

| Mode | KEK location | Backup | Notes |
|---|---|---|---|
| **Target: HSM** | Network HSM (or HSM-backed Azure Key Vault / similar if policy allows) | HSM vendor's backup with key-ceremony quorum | Preferred (section 5D). |
| **Chosen (zero cost, ADR-0005)** | Non-exportable key in a CNG Key Storage Provider on a dedicated, hardened KMS server (not the API server) | KEK generated in an offline key ceremony. **Two encrypted backup copies:** one held by the project owner (Ali), one sealed in SARC management's safe. Custody is SARC's, not a person's: the owner's copy must be handed over, and the handover recorded, when the role changes | Weaker: a full compromise of the KMS server can use (not export) the KEK. Migration path: import shares into HSM, rewrap all DEKs. |
| Rejected | TPM-bound key on the KMS server | Cannot be backed up | Server failure would destroy all data. |
| Rejected | DPAPI / DPAPI-NG | — | Not equivalent to HSM or TPM protection (section 8: do not claim it is). |

## 5. Lifecycle operations (section 27)

| Operation | What changes | Data rewritten? | Crash-safety rule |
|---|---|---|---|
| KEK rotation | New KEK version becomes current; old versions kept for unwrap | No | New version activated only after a verified test wrap/unwrap |
| DEK rewrapping | Wrapped DEK replaced by one under the new KEK; DEK unchanged | No | Write new KeyVersions row, verify unwrap, then mark old row superseded, in one transaction |
| DEK rotation / data re-encryption | New DEK; every chunk re-encrypted | **Yes** | Both DEK versions valid until the device reports completion and a full read-back verifies; header switches version last |
| Revocation | Device or key marked revoked; no further releases | No | Immediate; active sessions end at next heartbeat (≤ 30 s) or by push |
| Expiry | Key version usable until a date, then refused | No | Server clock only |
| Archival | Old key versions kept, unusable for new sessions, retained per policy | No | — |
| Recovery | Two-person approved, single-use, bound release to the recovery workstation | No | See RecoveryGuide (planned) |
| Destruction | Wrapped DEK deleted → data permanently unreadable | — | Two-person approval + retention policy + delay window (section 25) |

Key-version rollback is prevented by the server: a device presenting an older key version is refused and flagged (implemented in Core: `KeyVersionMismatch`).
