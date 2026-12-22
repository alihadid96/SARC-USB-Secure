# ADR-0001: .NET 10 and a platform-independent security core

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-21

## Context

Section 31 targets .NET 10 LTS. The product needs a Windows service, a server API and a
volume/driver layer, all of which share the same security rules: policy evaluation, endpoint trust,
lease signing and validation, and the session state machine.

## Decision

Put all security decision logic in `SARC.USB.Security.Core`, a .NET 10 class library that:

- has **no third-party dependencies**, only the .NET base class library (smaller supply-chain surface, section 30);
- has **no Windows-specific calls**, so it can be unit-tested on any OS in CI;
- talks to the operating system only through interfaces (`IMonotonicClock`, `ISessionTerminationSink`, `ILeaseSigner`, `ILeaseSignatureVerifier`).

The Windows service, the server API and the driver layer will reference this library and implement the interfaces.

Warnings are errors and the .NET analyzers run at `latest-recommended`.

## Consequences

- Security logic can be tested in isolation and reviewed in one place.
- Windows behaviour (power events, logoff, driver dismount) still needs separate integration
  tests on real Windows; passing core tests says nothing about those.
