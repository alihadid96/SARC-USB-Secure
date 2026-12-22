# Server Infrastructure Requirements

Status: proposed starting point. Sizes are estimates until measured (section 33).

## 1. Servers

| Role | Count | OS | Minimum (estimate) | Notes |
|---|---|---|---|---|
| Security API + Admin Dashboard | 1 active + 1 standby (restore from backup) | Windows Server 2022/2025 | 4 vCPU, 8 GB RAM | behind a load balancer; gMSA; no internet access needed |
| Key Management Service | 1 + 1 standby | Windows Server 2022/2025 | 2 vCPU, 4 GB RAM | **separate server**, only the API may reach it; HSM later |
| Database | none (embedded) | SQLite file on the API server (ADR-0007) | — | NTFS ACL, BitLocker on server disk, encrypted backups |
| AD CS issuing CA | existing or 1 new | Windows Server | — | Online Responder (OCSP) recommended; root CA offline |
| Load balancer / reverse proxy | 2 | — | — | must pass the client certificate through, or terminate mTLS and forward a verified identity securely |
| Lab environment | separate | — | — | isolated domain for Phases 2–7 (section 35) |
| DR site | per RPO/RTO | — | — | restores central service only; no offline unlock (section 25) |

## 2. Availability implication (section 11)

No offline unlock means: **if the API, KMS, AD or the network is down, nobody can open a protected USB.**
Field offices with poor connectivity cannot use the system. Proposed targets for SARC to approve:
availability 99.5 % in working hours, RTO 4 h, RPO 15 min for the key database.

## 3. Network

- Workstations → load balancer: TCP 443 only.
- API → KMS: dedicated port, mTLS, firewall-restricted to API servers.
- API → domain controllers: LDAPS 636, Kerberos 88.
- API → CA: OCSP/CRL HTTP.
- Admin dashboard reachable only from the admin network / privileged access workstations.

## 4. Licences and costs to confirm (section 31)

| Item | Status |
|---|---|
| Windows Server licences | Existing SARC agreements. No database licence needed (ADR-0007) |
| WinFsp | GPLv3; project is GPL-3.0 (ADR-0005). No cost |
| HSM | Not used (zero-cost decision, ADR-0005) |
| Code-signing certificate | From SARC's own AD CS, trusted via GPO (ADR-0005). No cost |
| Defender for Endpoint / Endpoint DLP | Not assumed licensed |
| Independent crypto review, penetration test | Volunteer / internal (ADR-0005); still required before production |
