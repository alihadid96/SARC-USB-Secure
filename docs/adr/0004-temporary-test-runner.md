# ADR-0004: Temporary dependency-free test runner

- **Status:** Accepted, temporary (replace in Phase 1)
- **Date:** 2026-12-21

## Context

The Phase 0 build environment could install the .NET 10 SDK from Ubuntu's package archive but could
not reach nuget.org, so xUnit and the Microsoft test SDK could not be restored.

## Decision

Use a small reflection-based runner (`tests/UnitTests/SARC.USB.Security.Core.Tests/Harness.cs`) with `[Test]`
methods and an `Assert` helper. It exits non-zero if any test fails or if no tests are found.

## Consequences

- Tests really compile and run; results in TEST-RESULTS.md are from real runs.
- No IDE test-explorer integration, no coverage report, no parallel runs.
- **Phase 1 action:** on SARC's CI, switch to xUnit (versions pinned in `Directory.Packages.props`),
  port the tests (method bodies port directly), add coverage, then delete the harness.
