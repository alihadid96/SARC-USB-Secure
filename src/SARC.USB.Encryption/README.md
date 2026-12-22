# SARC.USB.Encryption

**Status:** Proof of concept — implemented and unit-tested (Linux). Not yet tested on Windows or a physical USB.
**Not approved for production** until the independent review in ADR-0002 / ADR-0005 is done.

On-USB format v1 (docs/EncryptionDesign.md §3):
- `DeviceHeader` — authenticated, non-secret device header (HMAC-SHA256, key derived from the DEK).
- `EncryptedFile` — per-file chunked AES-256-GCM, 64 KiB chunks, random-access read/write, truncation detection.
- `KeyDerivation` — HKDF-SHA256 per-purpose keys.

Not yet implemented: directory nodes (encrypted names), WinFsp filesystem host, initialization workflow.
