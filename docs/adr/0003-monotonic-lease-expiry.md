# ADR-0003: Lease expiry measured on the client's monotonic clock

- **Status:** Accepted (Phase 0) — subject to independent review
- **Date:** 2026-12-21

## Context

Section 22 requires short-lived leases, protection against local clock manipulation, protection
against token replay, and no silent extension of expired authorization. If the server sent an
absolute expiry time and the client compared it with the Windows clock, a user who could change the
system time could keep a lease alive.

## Decision

1. The server signs a lease containing a validity **duration** (≤ 60 s by default, ≤ 5 min hard cap), not
   an expiry time the client must compare with its wall clock.
2. The client records its **monotonic** clock (`Stopwatch` / QueryPerformanceCounter) when it *sends*
   the request and sets expiry = send time + duration. Network delay can therefore only shorten a lease.
3. Every request carries a fresh 32-byte random nonce and a strictly increasing per-session sequence number.
   The server rejects reused nonces and non-increasing sequences. The lease echoes the nonce; the client
   accepts a lease only for its single outstanding request and consumes that request on acceptance.
4. Leases carry a strictly increasing per-session lease sequence; the client rejects older ones.
5. Leases are signed with ECDSA P-256/SHA-256 over a deterministic, domain-separated encoding of every
   field. Client trusts only pinned server public keys, by key ID.
6. The client clock is never used for authorization decisions on the server. Server-side time windows
   (temporary access, approval expiry) use the server clock only.
7. Sleep/hibernate terminates the session, so lease expiry is never evaluated across a power transition
   (QPC behaviour across sleep is not relied on).

## Consequences

- Changing the Windows clock has no effect on lease lifetime (tested: `LeaseLifetimeIgnoresWallClock`).
- A replayed request or response is rejected (tested).
- Replay state is currently in memory in a single process. With redundant API instances it must move
  to the shared database with atomic updates (tracked in IMPLEMENTATION-PLAN.md, Phase 2).
- An attacker with kernel or debugger access to the endpoint can still bypass client-side enforcement.
  That is outside what any client-side design can stop; see SECURITY.md.
