# ADR-0002: Encryption engine

- **Status:** **ACCEPTED** on 2026-12-22 by Ali (SARC IT, project owner). Proof-of-concept implementation started.
  Production use still requires the independent review below (release blocker).
- **Date:** 2026-12-21 (revised after sections 1–21 were received)
- **Decision owners:** SARC IT administration; independent cryptographic reviewer for the format

## Context

Mandatory requirements that decide the engine:

- Section 3: **AES-256 authenticated encryption**, integrity verification, unique key per USB, no password-only
  unlock, no offline unlock, no plaintext key on the USB.
- Section 4: BitLocker To Go is **not sufficient by itself**; prefer proven engines and maintained libraries;
  no custom filesystem driver or algorithm from scratch.
- Section 7: large files and capacities, random access, detection of modified data / metadata / headers /
  wrong keys / incomplete encryption; evaluate **chunk-based AES-256-GCM**; never one GCM message per drive.
- Section 28: XTS/CBC are not authenticated encryption; do not relax the requirement to fit a product.

## Options evaluated

Full comparison: [docs/EncryptionDesign.md §1](../EncryptionDesign.md).

| Option | Authenticated? | Domain-only enforceable? | Verdict |
|---|---|---|---|
| BitLocker To Go | No (removable drives default to AES-CBC 128; XTS-AES optional) | No: password / recovery-password unlock works on any Windows PC | **Rejected** (sections 3, 4) |
| VeraCrypt | No (XTS) | No: password/keyfile, offline by design | **Rejected** |
| Cryptomator + Cryptomator Hub | Yes (AES-GCM chunks) | No: user/device keys registered by the user, an Account Key and a vault recovery key allow access without the Hub; no machine-certificate binding | **Rejected as a product**; its published file-content construction is used as prior art |
| Windows-native APIs alone (CNG `AesGcm`) | Yes | Yes, but they are a library, not an engine | **Used** as the cryptographic library |
| Custom container format on CNG AES-256-GCM, exposed as a drive through a maintained user-mode filesystem framework (WinFsp, or Dokany as alternative) | Yes | Yes: the DEK exists only after server authorization | **Proposed** |

## Proposed decision

1. **Cryptography:** AES-256-GCM from .NET `System.Security.Cryptography.AesGcm` (Windows CNG). HKDF-SHA256 for key
   derivation. No algorithm is implemented by the project.
2. **Format:** per-file chunked encryption (64 KiB plaintext chunks), modelled on Cryptomator's published and
   publicly reviewed content-encryption scheme, with these documented additions: a final-chunk flag in the AAD
   (truncation detection), per-file keys derived from the device DEK (key separation), an authenticated device
   header, and a server-tracked device generation counter (rollback detection). Details in
   [EncryptionDesign.md §3](../EncryptionDesign.md). **Every addition is a deviation from the reviewed scheme and
   must be checked by the independent reviewer.**
3. **Filesystem integration:** user-mode filesystem through WinFsp (kernel driver is signed and maintained by its
   project; SARC writes no driver). Dokany to be compared in the proof of concept.
4. **Underlying USB filesystem:** exFAT.

## Conditions

- [x] Approved (2026-12-22).
- [x] WinFsp licence: **resolved by ADR-0005** — the project is GPL-3.0, compatible with WinFsp's GPLv3. Earlier analysis kept for the record: WinFsp is GPLv3 with a FLOSS exception, or a commercial licence (organisations:
      USD 6,000 per 3 years, up to 10 developers, per winfsp.dev, December 2026). SARC must decide between
      (a) a legal opinion that internal-only use does not trigger GPL distribution duties, (b) releasing the client
      as open source under the FLOSS exception, (c) buying the commercial licence, or (d) Dokany (licence to verify).
- [ ] Independent review of the format by someone other than the author (volunteer/academic, ADR-0005). **Blocks production, not the PoC.**
- [ ] The Phase 2 proof of concept confirms the TPM key-release mechanism ([CertificateConfiguration.md §4](../CertificateConfiguration.md)).

## Consequences

- SARC owns a custom on-disk format: long-term maintenance, versioning and review are permanent costs.
- File names, sizes and directory structure: names are encrypted, but the number of files and approximate sizes
  are visible on the USB.
- Files on the drive can only be read through SARC USB Secure on an authorized workstation. There is no
  emergency access path outside the central system, by design (section 11).
