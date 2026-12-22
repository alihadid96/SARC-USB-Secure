# TPM and Machine Certificate Design

Status: proposed. Items marked **[PoC]** must be proven in the Phase 2 lab before they are relied on.

## 1. Why certificates, not domain checks

Domain name, hostname, registry values or a copied executable prove nothing (section 2, scenarios B and C).
Machine identity = possession of a private key that the SARC CA certified and, for STRICT machines, that the TPM
proves cannot be exported.

## 2. Certificates per workstation

| Certificate | Template (proposed) | Key | Use |
|---|---|---|---|
| Machine authentication | `SARC-USB-MachineAuth` | ECDSA P-256 or RSA-2048, Microsoft Platform Crypto Provider (TPM), non-exportable | mTLS client authentication to the Security API |
| Key release | `SARC-USB-KeyRelease` | RSA-2048, Platform Crypto Provider, non-exportable, key-encipherment only | Decrypting machine-bound DEK packages |

Two keys are used so that one key never serves both signing and decryption.

Both templates: computer object enrolment, **auto-enrolment via GPO** to members of the authorized-computers group,
Subject = DNS name, SAN includes the computer objectGUID (or the CA maps the certificate to the AD computer object),
validity 1 year, renewal at 80 %, published CRL + OCSP (Online Responder).

## 3. TPM key attestation (section 6)

AD CS supports TPM key attestation for templates using the Platform Crypto Provider. Modes, strongest first:

1. **EK certificate** trust — CA trusts TPM manufacturers' EK CAs.
2. **EK public key** — IT records each machine's EKpub.
3. **User credentials** — weakest; trusts the enrolling machine's claim. **Not acceptable for STRICT.**

The issued certificate carries an issuance-policy OID showing which mode was used. The Security API maps
mode 1 or 2 → `TpmKeyAttestationVerified = true`. Machines without TPM 2.0 can only reach COMPATIBILITY through
an explicit, time-limited exception (Core: `CompatibilityApproval`). **[PoC]** confirm the OIDs and that SARC's
TPM models chain to known EK CAs.

## 4. Key-release mechanism **[PoC]**

To confirm on real hardware:

- Platform Crypto Provider performs RSA-OAEP with SHA-256 decryption on SARC's TPM models. If not, fall back to
  OAEP-SHA1 for the wrapping of the ephemeral key only (acceptable: OAEP-SHA1 is not broken for this use, but record the exception).
- Performance of one TPM decrypt per unlock (expected: tens to hundreds of ms).
- Keys remain usable by the service account and not by standard users.

## 5. Server-side validation order (all mandatory, fail closed)

1. TLS 1.3 (1.2 minimum) with client certificate required at the reverse proxy and in Kestrel.
2. Chain builds to the **pinned SARC issuing CA**, correct EKU, template OID.
3. Time validity against the server clock.
4. Revocation via OCSP, falling back to CRL. **Unknown ⇒ deny** (Core: `RevocationStatus.Unknown`; acceptance test T34.20).
5. Map certificate → AD computer objectGUID; account enabled; member of authorized group (Core: `MachineRecord`).
6. Attestation issuance policy → trust level (Core: `EndpointTrustEvaluator`).

## 6. Enrolment, renewal, revocation procedures (outline)

- **Enrol:** add computer to authorized group → GPO auto-enrolment → service reports cert thumbprint → admin approves in dashboard.
- **Renew:** auto-enrolment renews; new thumbprint must map to the same objectGUID; compatibility approvals are void on renewal (bound to thumbprint) and must be re-approved.
- **Revoke:** remove from group (effective at next heartbeat ≤ 30 s) **and** revoke the certificate (effective at next CRL/OCSP refresh).
- **Scenario D** relies on the group check, not on revocation timing.
