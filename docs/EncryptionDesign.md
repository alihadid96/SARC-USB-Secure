# Encryption Design

Status: **proposed design for review.** Not implemented. Gate G1 (ADR-0002) must be approved first.
Section references are to the SARC specification.

## 1. Technology comparison (section 4)

Rating: ✅ meets · ⚠️ partial / with work · ❌ does not meet. Based on vendor documentation; to be confirmed in the Phase 2 lab.

| Criterion | BitLocker To Go | VeraCrypt | Windows CNG APIs | Custom container (CNG AES-GCM) + WinFsp |
|---|---|---|---|---|
| Strict domain-only unlocking | ❌ password / recovery password works on any PC | ❌ password/keyfile | n/a (library) | ✅ DEK released only after server authorization |
| Authenticated encryption (sec. 3) | ❌ XTS-AES or AES-CBC | ❌ XTS | ✅ AES-GCM | ✅ |
| TPM integration | ⚠️ only for OS/fixed drives, not for removable drives | ❌ | ✅ Platform Crypto Provider | ✅ through key-release key (§ KeyManagement) |
| Machine-bound key protection | ❌ | ❌ | ✅ | ✅ |
| Central key management | ⚠️ recovery-key escrow to AD only | ❌ | n/a | ✅ |
| Recovery | ✅ but via recovery password usable anywhere | ❌ | n/a | ✅ central, two-person (section 10) |
| Windows 10/11 compatibility | ✅ built in | ✅ | ✅ | ✅ WinFsp supports Windows 10/11 |
| Deployment complexity | Low | Medium | n/a | High (driver package + service + PKI) |
| Performance | High (kernel, AES-NI) | High | High (AES-NI) | Medium: user-mode, to be benchmarked (section 33) |
| Maintenance | Microsoft | Community | Microsoft | **SARC owns the format and code** |
| Main limitation | No integrity, no domain binding | No integrity, offline | Not an engine | Custom format needs independent review; licence of WinFsp |

**Why not "BitLocker + our authorization service"?** The service could fetch BitLocker's numeric password from
the server and unlock. But the same numeric password, once seen, unlocks the drive on any Windows PC, and BitLocker
gives no integrity protection. Both break mandatory requirements (sections 3, 4, 28).

**Why not Cryptomator Hub?** It is the closest proven product, but device keys are registered by users rather than
bound to a TPM machine certificate, its Account Key works like a password on new devices, and vaults have a
recovery key meant for use when the Hub is unavailable. Those contradict sections 3 and 11.

## 2. Recommended engine

AES-256-GCM via .NET `AesGcm` (CNG), per-file chunked format (§3), exposed as a drive letter by a WinFsp user-mode
filesystem hosted by the SARC USB Windows Service. See ADR-0002 for conditions.

## 3. On-USB format v1 (proposed)

The USB holds only ciphertext and non-secret metadata (section 7).

```
E:\  (exFAT)
├── SARC-USB-SECURE.hdr      device header (non-secret, authenticated)
├── README-AR-EN.txt         plain notice: "Encrypted SARC drive. Use on a SARC computer."
└── d\                       ciphertext store
    ├── 00\ … ff\            two-level fan-out by file ID
    │   └── <fileId>.c       one file per plaintext file or directory node
```

### 3.1 Keys

| Key | Derivation | Where it exists in plaintext |
|---|---|---|
| DEK (per USB, 256-bit, random) | CSPRNG on the Key Management Service | KMS (inside HSM / KSP boundary), workstation service memory during a session |
| Header MAC key | HKDF-SHA256(DEK, info = "SARC-USB/v1/header") | service memory only |
| File content key | HKDF-SHA256(DEK, salt = fileId, info = "SARC-USB/v1/content") | service memory only |
| Directory key | HKDF-SHA256(DEK, salt = dirId, info = "SARC-USB/v1/dir") | service memory only |

Per-file keys keep the number of GCM operations under one key small, so random 96-bit nonces stay far below the
NIST SP 800-38D limit of 2^32 invocations per key.

### 3.2 Device header (`SARC-USB-SECURE.hdr`)

Fields: magic `SARCUSB1`, format version, DeviceId (GUID, server-issued), KeyVersion, algorithm suite ID,
creation time (UTC), state (`Initializing` / `Ready`), device generation, HMAC-SHA256 over all previous fields with
the header MAC key.

- The DeviceId is read **before** authentication and is only a lookup hint for the server. The server's authorization
  decision does not trust it beyond that; after the DEK is released the service verifies the header MAC and **locks
  and reports** on failure (tampered header / wrong key detection, section 7).
- A header in state `Initializing` is never mounted for normal use (incomplete encryption, section 7, AT-15).

### 3.3 File content (from Cryptomator's published scheme, with additions)

```
file := header || chunk_0 || chunk_1 || … || chunk_n
header := fileId (32 B random) || nonce (12 B) || GCM(content key, nonce, metadata, AAD = "SARC-USB/v1/fhdr" || DeviceId) || tag (16 B)
chunk_i := nonce_i (12 B random, fresh on every write) || GCM(content key, nonce_i, plaintext_i ≤ 64 KiB, AAD_i) || tag_i
AAD_i := "SARC-USB/v1/chunk" || fileId || uint64_be(i) || uint8(isFinal)
```

| Property | Mechanism |
|---|---|
| Modified data detected | GCM tag per chunk |
| Reordered chunks detected | chunk index in AAD |
| Chunk moved between files detected | fileId in AAD |
| **Truncation detected** (addition) | `isFinal` flag in AAD: last chunk must carry 1, no chunk after it |
| Random-access read/write | only the affected 64 KiB chunk is decrypted / re-encrypted |
| Large files | chunk index is 64-bit; no file-size limit from the format (exFAT limits apply) |

### 3.4 Names and directories

Each directory is a directory-node file containing (name, type, childFileId) entries, encrypted with the directory
key and AES-GCM. Plaintext names never appear on the USB. (Cryptomator uses AES-SIV for names; .NET has no AES-SIV,
so directory nodes are used instead — **deviation for review**.)

### 3.5 Rollback detection (addition)

Because unlock is always online (section 11), the server can remember state:

1. Before the first write in a session the service asks the server to record `pendingGeneration = committed + 1`.
2. When the drive is locked cleanly the header is rewritten with the new generation and the server is told to commit it.
3. At unlock the header generation must equal `committed` or `pending`. Anything older ⇒ **rollback detected**,
   access denied, clone alert.

Limitation: this detects restoring an old copy of the **whole device**. Replacing a single chunk with an older valid
version of the same chunk is **not** detected by v1. The reviewer must decide whether v1 needs a per-file Merkle tree.

### 3.6 Crash and removal behaviour (sections 7, AT-15)

| Event | Behaviour |
|---|---|
| Power loss mid-chunk write | That chunk's tag fails on next read; file reported damaged, never silently returned. |
| Unexpected removal during session | Session ends; header generation stays `pending`; next unlock accepted (generation = pending) and a consistency scan runs. |
| Interrupted initialization | Header stays `Initializing`; server record stays `Initializing`; drive refused until re-initialized. |
| Format of a USB | Only after explicit user confirmation and, if the drive is not empty, a verified backup (rules 12–14). |

### 3.7 Not decided — for the reviewer

- Chunk size (64 KiB vs Cryptomator's 32 KiB) — performance vs overhead.
- Per-file Merkle tree for chunk rollback.
- Whether the directory-node approach leaks more structure than AES-SIV names.
- Nonce strategy: random (proposed) vs counter per file.
