# ADR-0005: Fully open source, no paid components

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decided by:** Ali (SARC IT), project owner

## Decision

1. The whole project is open source under **GPL-3.0-or-later** (`LICENSE`).
2. No component may require payment. Consequences for earlier designs:

| Item | Paid option dropped | Zero-cost replacement | Effect on security |
|---|---|---|---|
| WinFsp | Commercial licence | WinFsp under GPLv3; SARC USB Secure is itself GPLv3, so licences are compatible | None |
| HSM for the KEK | HSM | Non-exportable key in a CNG Key Storage Provider on a dedicated KMS server + offline backup (KeyManagement.md §4) | **Weaker**: a full compromise of the KMS server can *use* the KEK. Recorded residual risk |
| Code-signing certificate | Public CA | Code-signing certificate from SARC's own AD CS, trusted on domain machines through GPO | None inside the domain (only domain machines matter) |
| Independent cryptographic review | Paid firm | Publish the format openly (the repository is public) and ask for volunteer / academic review; document every finding | **Release blocker stays** (sections 28, 36): production use is not approved until a review by someone other than the author has happened and is recorded |
| Penetration test | Paid firm | Internal test using section 34 / 19 test lists; volunteer reviewers | Same as above: recorded as a section 36 gap until done |
| Defender for Endpoint / Endpoint DLP | Licences | Built-in Windows features only (App Control for Business, Credential Guard where supported, GPO hardening) | DLP coverage weaker; residual risk |

3. Requirements are **not** weakened to make this work. Where zero cost lowers a protection, it is listed in SECURITY.md §1a.

## Consequences

- The source code is public. That is fine by design: security depends on keys and machine identity, not on secret code.
  **No key, credential, server name list, or SARC-internal configuration may ever be committed.** Configuration
  lives on SARC servers only. Add secret scanning to CI (section 30).
- Anyone can reuse the code, which also makes volunteer review possible.
