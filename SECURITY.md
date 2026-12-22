# Security Properties and Residual Risks

Status: Phase 1 (design). Nothing here has been independently reviewed.

## 1. What this product does and does not do

It **controls when** a protected USB drive can be read or written: only on an approved workstation, for an
authorized user, while the central service keeps confirming it.

It **does not prevent data exfiltration on its own**. Once data is shown to an authorized user on an
endpoint, that user (or malware running as them) can copy, photograph, print, upload or re-save it.
USB encryption must be combined with endpoint controls (section 29) and policy. (REQ-29.4)

## 1a. Security limitations and residual risks (section 21, item 12)

1. **Compromised authorized workstation:** while a drive is unlocked, malware or a local administrator can read files
   and the DEK from memory. Mitigated by short sessions and endpoint controls, not eliminated.
2. **Authorized users can copy data.** Encryption controls where the drive opens, not what the user does with the files.
3. **No offline access, ever.** API, KMS, SQL, AD, CA/OCSP or network outage ⇒ nobody can open a drive. Field offices
   without reliable connectivity cannot use the system. This is a business risk SARC must accept explicitly.
4. **Clone detection, not prevention** (§4).
5. **Chunk-level rollback** within a file is not detected by format v1 (EncryptionDesign §3.5).
6. **Metadata leakage:** number of files and approximate sizes are visible on the USB.
7. **Interim KEK protection** without an HSM: a full compromise of the KMS server can use the KEK.
8. **COMPATIBILITY machines** (no TPM) have exportable keys; a local admin there can impersonate the machine until the approval expires.
9. **Custom format risk:** SARC owns a cryptographic format; it is safe only after independent review and remains a maintenance commitment.
10. **Losing all KEK copies destroys all data.** No backdoor exists by design; backup discipline is mandatory.
11. **No HSM** (zero-cost decision): the KEK is protected by Windows key isolation only.
12. **No paid review:** until a volunteer/academic review of the format is recorded, the engine is a proof of concept, not approved for production.
13. **Few key custodians:** two backup copies (project owner + management safe). Custody must transfer when roles change.

## 2. Properties implemented in Phase 0 (unit-tested logic)

| Property | Mechanism |
|---|---|
| Deny by default; explicit deny wins | `AccessPolicyEvaluator` |
| AD account enabled + authorized-group membership required | `AccessPolicyEvaluator` + `MachineRecord` |
| Certificate chain, expiry and revocation all required; unknown revocation denies | `EndpointTrustEvaluator` |
| Identity from server-validated objectGUIDs only | `ValidatedPrincipal`, `DirectoryObjectId` |
| STRICT endpoint trust by default, no silent downgrade | `EndpointTrustEvaluator` |
| Short leases, no extension after expiry | `LeaseClient`, `SessionController` |
| Clock-change resistant | Monotonic expiry (ADR-0003) |
| Replay resistant | Nonce + per-session sequences, single-use acceptance |
| Tamper-evident leases | ECDSA P-256 signature over every field, pinned keys |
| Immediate block, bounded shutdown, guaranteed zeroization call | `SessionController.TerminateAsync` |

## 3. What termination cannot do (REQ-22.19, REQ-27.10)

Ending a session, revoking a device or revoking a workstation **stops future access only**. It cannot:

- delete plaintext already copied off the drive, cached by applications, or written to temp files;
- recover a data key extracted from memory of a compromised endpoint (kernel access, debugger, DMA, memory dump);
- stop a compromised endpoint that ignores the client software. Client-side enforcement assumes the
  endpoint is not under attacker control at the kernel level.

If a key may have been exposed, the response is **re-encryption with a new DEK**, not just revocation.

## 4. USB identity limits (REQ-26.11)

Commodity USB drives can be cloned bit-for-bit, and serial numbers can be spoofed. The design therefore
offers **clone detection** (concurrent-session limit, key-version checks, alerts), not **clone prevention**.
A perfect copy used while the original is idle and at the same key version is not distinguishable.
Hardware-backed identity (secure-element USB drives) would be needed for prevention; to be evaluated.

## 5. Plaintext exposure on the endpoint — initial analysis (REQ-29.2)

| Channel | Current status | Planned mitigation |
|---|---|---|
| Hibernation file | Session ends and keys are zeroized on suspend | Also: policy to disable hibernation where possible |
| Pagefile | **Open.** Managed memory can be paged out | VirtualLock for key pages in the service; consider pagefile clearing at shutdown |
| Crash dumps | **Open.** A dump can contain keys/plaintext | Restrict dump settings by policy; protect dump location |
| Temp files, app caches, Office AutoSave, Search index | **Open** | App Control / DLP evaluation (Phase 4); exclude protected volume from indexing |
| Clipboard | **Open** | DLP evaluation |
| Memory inspection by admin/malware | Residual risk | Credential Guard / HVCI reduce, do not remove |

## 6. Known limits of Phase 0 code

- `SensitiveBuffer` pins and zeroes memory but does not lock it against paging.
- Replay state is in memory: restarting the server forgets sequences. Acceptable only for a single instance
  in development. Must be persisted before any deployment.
- `LeaseIssuer` signing key is a software ECDSA key in tests; production needs HSM or non-exportable CNG.
- No IPC, service, driver or server code exists, so none of their attack surface has been addressed yet.

## 7. Reporting

Security issues: report to SARC IT security (contact to be added). Do not open public issues.
