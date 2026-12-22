# Discovery

**Status:** Replaced by the built-in readiness check (ADR-0006).

The separate PowerShell readiness scripts were removed at SARC's request (2026-12-22). The same checks now run
inside the product: `src/SARC.USB.Platform.Windows/WindowsReadinessProbe.cs` collects the facts and
`SARC.USB.Security.Core.Readiness.ReadinessEvaluator` explains each result in Arabic and English.
The client will show this screen at first start and from a "Check this computer" button.
