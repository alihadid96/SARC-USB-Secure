# ADR-0006: Readiness check built into the product

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Section 1 asks for a discovery and readiness assessment before implementation. SARC chose to skip a separate scan
and work directly, with every check inside the application. SARC reports that most workstations are Intel Core
i5/i7 10th generation or newer; those platforms normally provide a firmware TPM 2.0 (Intel PTT), but it may be
disabled in the BIOS, especially on machines still running Windows 10.

## Decision

- Removed the PowerShell readiness scripts.
- `SARC.USB.Platform.Windows.WindowsReadinessProbe` collects facts (domain join, TPM version, Platform Crypto
  Provider, Secure Boot, OS build, SARC certificates). It only reads; it changes nothing.
- `SARC.USB.Security.Core.Readiness.ReadinessEvaluator` turns the facts into a checklist with Arabic and English
  messages and a fix for each problem (e.g. "Enable Intel PTT in the BIOS").
- The client will show this at first start and on demand. The service will send the report to the server so the
  dashboard can show which machines need attention, which gives IT the same inventory a scan would have.

## Important limit

The local readiness screen is **advisory only**. The server never trusts it: access decisions come from the
certificate, TPM attestation and AD, checked on the server (section 6).
