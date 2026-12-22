# Assumptions and Open Questions

Sections 1–21 were received on 2026-12-21 and reconciled. Status: **Open** unless marked.

## A. Specification

| ID | Item | Status |
|---|---|---|
| A-01 | Sections 1–21 missing | **Closed** — received and reconciled |
| A-02 | Authenticated encryption mandatory | **Closed** — confirmed by sections 3, 7 |
| A-03 | Unlock, enrolment, recovery flows and UI | **Closed** — sections 9, 10, 16 |
| A-04 | .NET 10 LTS | **Closed** — section 5 |
| A-05 | Departments: proposed as one AD security group per department, not the free-text `department` attribute | Open — confirm with SARC |
| A-06 | Who may initialize (encrypt) a new USB? Proposed: a configurable `SARC-USB-Initializers` group (section 12 "USB initialization permissions") | Open |
| A-07 | Is a USB owned by one employee, or shared within a department? Schema supports both | Open |

## B. Environment

| ID | Assumption | Status |
|---|---|---|
| B-01 | AD CS may not exist yet; it is required (free, part of Windows Server) | Open — install in the lab first |
| B-02 | Most workstations are Core i5/i7 10th gen or newer, so firmware TPM 2.0 (Intel PTT) is normally available, possibly disabled in BIOS. The built-in readiness check reports it per machine | **Answered 2026-12-22** |
| B-03 | No offline access | **Closed** — section 11 mandates it. Availability impact accepted by SARC? (see C-10) |
| B-04 | No HSM, by decision (ADR-0005). KEK in non-exportable KSP; two backups: owner + management safe | **Decided 2026-12-22** |
| B-05 | Optional Microsoft security products not licensed | Open |
| B-06 | Wazuh in use or planned | Open |

## C. Design choices (confirm or change)

| ID | Choice |
|---|---|
| C-01 | AD objectGUID for all identity checks |
| C-02 | Workstation lock ends the session (configurable) |
| C-03 | Sleep/hibernate always ends the session |
| C-04 | One concurrent session per USB |
| C-05 | Lease ≤ 5 min hard cap; ≥ 2× heartbeat |
| C-06 | Bounded shutdown 10 s |
| C-07 | Compatibility approvals ≤ 30 days, bound to the certificate |
| C-08 | Deny Write ⇒ read-only; Deny Read ⇒ no access |
| C-09 | Network loss: current lease runs out (≤ 60 s) |
| C-10 | Proposed availability target 99.5 % working hours, RTO 4 h, RPO 15 min |
| C-11 | Wrapped DEK kept only in the central database, not on the USB (section 8 allows either) |
| C-13 | Central database is embedded SQLite, not SQL Server (ADR-0007); one active central server |
| C-12 | Two certificates per workstation (auth + key release) |
