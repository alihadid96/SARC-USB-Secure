# SARC.USB.Platform.Windows

**Status:** Compiles; **not yet run on Windows.**

Windows-only code that uses system DLLs and the .NET base library only (no NuGet packages).
- `WindowsReadinessProbe` — read-only collection of domain join, TPM version, Platform Crypto Provider,
  Secure Boot, OS build and SARC certificates, for the built-in readiness screen (ADR-0006).
