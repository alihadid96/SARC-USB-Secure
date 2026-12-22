# Threat Model

Status: draft for Gate G0 review. Covers the 20 threats required by section 14, plus extra threats found in Phase 0.
"AT-n" = section 19 acceptance test n. "T34.n" = section 34 test n. Impact: H/M/L.

## Assumptions

- The attacker never has the KEK, and never controls the KMS or the Security API (those cases are threats 16–17).
- Client-side enforcement assumes the authorized workstation's kernel is not under attacker control (threat 10).

## Section 14 threats

| # | Threat | Attack scenario | Impact | Mitigation | Residual risk | Security test |
|---|---|---|---|---|---|---|
| 1 | USB theft | Thief reads the drive on any computer | H | AES-256-GCM, DEK never on the USB, unlock needs server + attested machine | Metadata leak: file count, approx. sizes | AT-02, raw-image inspection |
| 2 | USB loss | As 1, plus finder brings it to a SARC office | H | As 1; device can be revoked in the dashboard | Finder with an authorized PC and valid user can open it until revoked | AT-09, T34.02 |
| 3 | USB cloning | Bit-for-bit copy used elsewhere or later | M | Concurrent-session limit, key-version check, server generation counter, clone alert | Copy used while original is idle and unchanged is not distinguishable | T34.08, T34.15 |
| 4 | Application copying | Client copied to a personal PC | H | Unlock needs a TPM key + certificate issued by the SARC CA; the app holds no secret | None from copying alone | AT-03 |
| 5 | Unauthorized personal computer | Employee's home PC, real credentials | H | No password path; machine certificate + AD group required | — | AT-02, Scenario B |
| 6 | Spoofed domain membership | PC named into `sarc.local` / fake DNS suffix / hostname change | H | Name, domain, registry never used for decisions; mTLS cert → AD objectGUID | — | AT-04, AT-05, Scenario C |
| 7 | Stolen employee credentials | Attacker logs on to a SARC PC as the victim | M | Machine must be authorized; user rules; audit; AD account disable takes effect ≤ 30 s | On an authorized PC, stolen credentials work like the real user | user-revocation test T34.04 |
| 8 | Machine certificate theft | Copy cert + key to another PC | H | Non-exportable TPM key, attestation for STRICT; software-key machines only by exception | COMPATIBILITY machines' keys can be stolen by a local admin | attestation-negative test, export attempt |
| 9 | TPM compromise | Physical TPM attack, firmware bug, bus sniffing | M | Patch TPM firmware, revoke affected models, short leases | Advanced physical attacks remain possible | TPM model inventory review |
| 10 | Compromised authorized workstation | Malware/local admin on an authorized PC reads files or DEK while unlocked | H | Session ends on lock/suspend/logoff; App Control, Credential Guard, EDR, DLP (section 29) | **Data and the DEK can be exposed while unlocked. Cannot be eliminated by this product.** | Endpoint hardening review, pen test |
| 11 | Administrator account compromise | Attacker uses an admin account to grant access or revoke widely | H | MFA, PAW, role separation, two-person for recovery/destroy, alerts, tamper-evident audit | One admin can still change allow-rules (alerting only) | AT-12, admin-abuse tests |
| 12 | Malicious insider | Authorized user copies files off the drive | H | Audit, read-only rules, DLP (if licensed) | **Encryption does not stop an authorized user copying data** | DLP evaluation |
| 13 | Key extraction attempts | Memory dump, pagefile, crash dump, hiberfil on workstation; DB dump on server | H | Keys only in service memory, VirtualLock, zeroize, terminate on suspend; DB has wrapped keys only; KEK in HSM/KSP | Live-memory attack on an unlocked authorized PC (see 10) | dump inspection tests |
| 14 | API replay attacks | Capture and resend unlock / lease messages | H | Nonce + sequence, single-use leases, signed leases bound to session/device/machine; TLS | — | T34.06 (logic tested) |
| 15 | Man-in-the-middle | Intercept TLS, fake API | H | TLS 1.3, mTLS, pinned SARC CA on client, pinned lease-signing keys; no validation bypass (rules 5–6) | Compromise of the SARC CA itself | TLS interception test |
| 16 | Database compromise | Attacker copies or alters the SQLite database file | H | Wrapped DEKs only; KEK not in DB; NTFS ACL + BitLocker on the server disk; encrypted backups; append-only triggers + hash-chained audit | Attacker who alters policies can grant access → detected by audit review | DB-tamper test |
| 17 | Central server compromise | Attacker controls the API or KMS host | H | KMS separated from API; HSM target; alerting; offline KEK backup | Full KMS compromise can release DEKs (interim mode can use the KEK) | pen test, AT-16 |
| 18 | Power failure during encryption | Power cut while initializing or writing | M | Header `Initializing` until complete; per-chunk tags; server state must match | Last unflushed writes lost | AT-15, T34.17 |
| 19 | Unexpected USB removal | Drive pulled while unlocked | M | Session terminates; chunk tags detect torn writes; consistency scan on next unlock | Data written in the last seconds may be lost | AT-15 |
| 20 | Recovery abuse | Admin uses recovery to read a colleague's drive | H | Two different admins (enforced in DB schema), bound to device + workstation + expiry, single use, full audit, recovery workstation only | Two colluding admins | AT-12, AT-13, T34.18 |

## Additional threats

| # | Threat | Mitigation | Status |
|---|---|---|---|
| 21 | Clock manipulation on the workstation | Monotonic lease expiry (ADR-0003) | Logic tested |
| 22 | Revocation server (CRL/OCSP) unreachable | Unknown revocation ⇒ deny | Logic tested |
| 23 | Service killed to stop termination | Mounted filesystem dies with the service process (user-mode WinFsp host) | To verify in PoC |
| 24 | Local process asks the service to unlock | Named-pipe IPC with strict ACL, caller identity check, no "unlock with key" command | Planned |
| 25 | Malicious update package | Authenticode, signed MSI, update rollback protection | Planned |
| 26 | Replay state lost on server restart | Stored in SQLite (`LeaseSequences`, `SeenNonces`); sequences kept after session end | **Tested** (`ReplayState_SurvivesRestart`) |
| 27 | Ransomware on central infrastructure | Offline, immutable backups; KEK shares offline | Planned |
