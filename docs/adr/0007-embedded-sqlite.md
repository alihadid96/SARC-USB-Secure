# ADR-0007: Embedded SQLite instead of SQL Server

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decided by:** Ali (SARC IT), project owner. Deviation from section 13 ("Use SQL Server").

## Decision

The central server stores its data in **one SQLite database file** (`%ProgramData%\SARC USB Secure\server.db`),
accessed through the SQLite C library that ships with Windows (`winsqlite3.dll`). Nothing to install, no licence,
no separate database server. Implemented in `src/SARC.USB.Data`.

All section 13 design rules are kept and enforced by the database itself: foreign keys (refuses to open if they
cannot be enabled), CHECK constraints, partial unique indexes, the two-person recovery rule, append-only audit
triggers, UTC timestamps. Replay state is persisted (closes THREAT 26).

## Consequences

| Topic | Effect |
|---|---|
| Installation | None. The schema is created automatically on first start |
| High availability (section 25) | **Reduced.** SQLite is a local file: one active central server. Redundant *active* API servers are not possible. Recovery = restore the latest backup on a standby server. RTO depends on how fast IT restores it |
| Backups | Online backup of the file while the service runs (to implement: SQLite backup API), encrypted copy kept off the server, restore tested (section 25) |
| Encryption at rest | No TDE. The file holds only wrapped keys (never plaintext keys). Protect with NTFS ACL (service account + administrators), BitLocker on the server disk, and encrypted backups |
| Performance | More than enough for SARC's scale (one row per heartbeat every 30 s per open USB) |
| Windows versions | Needs SQLite ≥ 3.24 (checked at start-up). If an old Windows has an older `winsqlite3.dll`, the public-domain `sqlite3.dll` can be placed next to the program |
| Migration later | The schema is standard SQL; moving to SQL Server or PostgreSQL later is possible if HA becomes necessary |
