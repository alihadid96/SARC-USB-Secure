# Active Directory Integration — `sarc.local`

Status: proposed.

## 1. Groups (configurable, section 6)

Defaults from section 6; real names and objectGUIDs are set in server configuration (Core: `UsbSecurityGroupOptions`,
which refuses blank names and refuses two roles sharing one group).

| Role | Default group | Members | Used for |
|---|---|---|---|
| Authorized computers | `SARC-USB-Authorized-Computers` | computer accounts | unlock allowed; certificate auto-enrolment |
| Administrators | `SARC-USB-Administrators` | admin user accounts | dashboard: devices, computers, policy |
| Recovery administrators | `SARC-USB-Recovery-Administrators` | admin user accounts | create / approve recovery (two different people) |
| Auditors | `SARC-USB-Auditors` | user accounts | read-only audit access |
| *(recommended extra)* Initializers | `SARC-USB-Initializers` | users or computers | allowed to initialize new USB drives (section 12) |

Recommended OU: `OU=SARC-USB-Secure,OU=Groups,DC=sarc,DC=local`. Group changes should be restricted to Domain
Admins and audited.

## 2. How the server queries AD

- Service account: gMSA `sarc-usbapi$` with **read-only** directory access. No write rights to AD.
- LDAPS (636) or LDAP with signing + channel binding to domain controllers.
- Lookups by **objectGUID**; group membership evaluated transitively (`LDAP_MATCHING_RULE_IN_CHAIN`, OID 1.2.840.113556.1.4.1941) on every authorization, with a short cache (≤ 30 s) so that removal from a group takes effect within one heartbeat.
- Checks per request: computer account exists, `userAccountControl` not disabled, member of authorized group;
  for the user: account enabled, group and department membership for access rules.
- **If AD cannot be reached: deny** (section 11).

## 3. Departments

Section 23 allows department-based rules. Proposed: one security group per department
(e.g. `SARC-Dept-Finance`), because the `department` attribute is free text that users or HR systems may change
inconsistently. Confirm with SARC (ASSUMPTIONS A-05).

## 4. User identity

The client process runs as the logged-on user; the service obtains the user's identity from the Windows session and
the API validates it through Kerberos (Negotiate) on the same mTLS connection. Client-supplied usernames are never trusted (section 6).

## 5. Group Policy outline (details in Phase 6)

| GPO | Target | Settings |
|---|---|---|
| SARC-USB-Client-Install | authorized computers | MSI assignment, service auto start, client config (API URL, pinned CA thumbprint) |
| SARC-USB-Cert-AutoEnroll | authorized computers | auto-enrolment for both templates |
| SARC-USB-Removable-Storage | all workstations | deny write to removable drives except the SARC USB Secure mounted volume; exceptions for initialization (section 12; evaluate Defender Device Control if licensed) |
| SARC-USB-Endpoint-Hardening | authorized computers | crash dump limits, hibernation policy, Search indexing exclusion of the mounted drive |

The removable-storage policy must be tested so it does not block the service from reading the raw USB it serves
(section 12). Employees do **not** get local administrator rights (AT-26).
