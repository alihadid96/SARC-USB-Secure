using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Security.Core.Tests;

public static class ReadinessAndGenerationTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 9, 0, 0, TimeSpan.Zero);
    private static readonly ReadinessOptions Options = new();

    private static PlatformFacts Good() => new()
    {
        DomainJoined = true, DomainName = "SARC", TpmPresent = true, TpmMajorVersion = 2, PlatformCryptoProviderAvailable = true,
        SecureBootEnabled = true, OsBuild = 26100, MachineAuthCertificatePresent = true,
        MachineAuthCertificateNotAfterUtc = Now.AddDays(200), KeyReleaseCertificatePresent = true,
        RemovableStorageDeniedForUsers = true, RemovableStorageDeniedForComputer = false,
    };

    private static ReadinessCheck Get(ReadinessReport r, string id) => r.Checks.Single(c => c.Id == id);

    [Test(Covers = "ADR-0006 built-in readiness")]
    public static void FullyPreparedMachine_IsReady()
    {
        var r = ReadinessEvaluator.Evaluate(Good(), Options, Now);
        Assert.Equal(ReadinessVerdict.Ready, r.Verdict);
        Assert.True(r.Checks.All(c => c.Status == CheckStatus.Pass));
    }

    [Test(Covers = "ADR-0006: every message has Arabic and English")]
    public static void AllMessagesAreBilingual()
    {
        var bad = new PlatformFacts { DomainJoined = false, TpmPresent = false, PlatformCryptoProviderAvailable = false, SecureBootEnabled = false, OsBuild = 10240, MachineAuthCertificatePresent = false, KeyReleaseCertificatePresent = false, RemovableStorageDeniedForUsers = false, RemovableStorageDeniedForComputer = false };
        foreach (var facts in new[] { Good(), bad, new PlatformFacts() })
        {
            foreach (var c in ReadinessEvaluator.Evaluate(facts, Options, Now).Checks)
            {
                Assert.False(string.IsNullOrWhiteSpace(c.MessageEn) || string.IsNullOrWhiteSpace(c.MessageAr), $"{c.Id} lacks a message.");
                Assert.True((c.FixEn is null) == (c.FixAr is null), $"{c.Id} fix text is not bilingual.");
            }
        }
    }

    [Test]
    public static void FirmwareTpmDisabled_NeedsActionWithBiosHint()
    {
        var r = ReadinessEvaluator.Evaluate(Good() with { TpmPresent = false, TpmMajorVersion = null }, Options, Now);
        Assert.Equal(ReadinessVerdict.NeedsAction, r.Verdict);
        Assert.True(Get(r, "tpm").FixEn!.Contains("PTT", StringComparison.Ordinal));
    }

    [Test]
    public static void Tpm12_Fails() =>
        Assert.Equal(CheckStatus.Fail, Get(ReadinessEvaluator.Evaluate(Good() with { TpmMajorVersion = 1 }, Options, Now), "tpm").Status);

    [Test(Covers = "Section 31: Windows 10 only with ESU/LTSC")]
    public static void Windows10_IsWarningNotFail()
    {
        var r = ReadinessEvaluator.Evaluate(Good() with { OsBuild = 19045 }, Options, Now);
        Assert.Equal(CheckStatus.Warning, Get(r, "os").Status);
        Assert.Equal(ReadinessVerdict.Ready, r.Verdict);
        Assert.Equal(CheckStatus.Fail, Get(ReadinessEvaluator.Evaluate(Good() with { OsBuild = 18363 }, Options, Now), "os").Status);
        Assert.Equal(CheckStatus.Fail, Get(ReadinessEvaluator.Evaluate(Good() with { OsBuild = 22000 }, Options, Now), "os").Status);
    }

    [Test(Covers = "Found on Windows Server 2025 CI: server must not be labelled Windows 11")]
    public static void ServerOs_IsNotReportedAsWindows11()
    {
        var c = Get(ReadinessEvaluator.Evaluate(Good() with { OsBuild = 26100, IsServerOs = true }, Options, Now), "os");
        Assert.Equal(CheckStatus.Warning, c.Status);
        Assert.True(c.MessageEn.Contains("Server", StringComparison.Ordinal) && !c.MessageEn.Contains("Windows 11", StringComparison.Ordinal));
    }

    [Test]
    public static void CertificateExpiry_FailsWhenExpired_WarnsWhenClose()
    {
        Assert.Equal(CheckStatus.Fail, Get(ReadinessEvaluator.Evaluate(Good() with { MachineAuthCertificateNotAfterUtc = Now }, Options, Now), "cert").Status);
        Assert.Equal(CheckStatus.Warning, Get(ReadinessEvaluator.Evaluate(Good() with { MachineAuthCertificateNotAfterUtc = Now.AddDays(10) }, Options, Now), "cert").Status);
    }

    [Test]
    public static void UnknownFacts_NeedAction_ExceptSecureBootWhichOnlyWarns()
    {
        var r = ReadinessEvaluator.Evaluate(new PlatformFacts(), Options, Now);
        Assert.Equal(ReadinessVerdict.NeedsAction, r.Verdict);
        Assert.Equal(CheckStatus.Warning, Get(r, "secureboot").Status);
        Assert.Equal(CheckStatus.Unknown, Get(r, "tpm").Status);
    }

    [Test(Covers = "SARC-only USB: Windows policy check")]
    public static void UsbPolicy_PassWarnFail()
    {
        Assert.Equal(CheckStatus.Pass, Get(ReadinessEvaluator.Evaluate(Good(), Options, Now), "usbpolicy").Status);
        Assert.Equal(CheckStatus.Warning, Get(ReadinessEvaluator.Evaluate(Good() with { RemovableStorageDeniedForUsers = false, RemovableStorageDeniedForComputer = true }, Options, Now), "usbpolicy").Status);
        var none = ReadinessEvaluator.Evaluate(Good() with { RemovableStorageDeniedForUsers = false, RemovableStorageDeniedForComputer = false }, Options, Now);
        Assert.Equal(CheckStatus.Fail, Get(none, "usbpolicy").Status);
        Assert.Equal(ReadinessVerdict.NeedsAction, none.Verdict);
        Assert.Equal(CheckStatus.Warning, Get(ReadinessEvaluator.Evaluate(Good() with { RemovableStorageDeniedForUsers = null }, Options, Now), "usbpolicy").Status);
    }

    [Test(Covers = "Decision 2026-12-22: only SARC drives")]
    public static void UsbAdmission_OnlySarcAllowed()
    {
        Assert.Equal(UsbAdmission.Allow, UsbAdmissionPolicy.Decide(UsbVolumeKind.Sarc, UsbEnforcementMode.SarcOnly));
        Assert.Equal(UsbAdmission.Block, UsbAdmissionPolicy.Decide(UsbVolumeKind.NotSarc, UsbEnforcementMode.SarcOnly));
        Assert.Equal(UsbAdmission.Block, UsbAdmissionPolicy.Decide(UsbVolumeKind.DamagedSarcHeader, UsbEnforcementMode.SarcOnly));
        Assert.Equal(UsbAdmission.ReportOnly, UsbAdmissionPolicy.Decide(UsbVolumeKind.NotSarc, UsbEnforcementMode.AuditOnly));
        Assert.Equal(UsbAdmission.Allow, UsbAdmissionPolicy.Decide(UsbVolumeKind.Sarc, UsbEnforcementMode.AuditOnly));
        Assert.Throws<ArgumentOutOfRangeException>(() => UsbAdmissionPolicy.Decide(UsbVolumeKind.NotSarc, (UsbEnforcementMode)9));
    }

    [Test(Covers = "EncryptionDesign §3.5 rollback detection")]
    public static void Generation_CommittedAndPendingAllowed()
    {
        Assert.Equal(GenerationCheckResult.Committed, DeviceGenerationPolicy.Check(5, 5, null));
        Assert.Equal(GenerationCheckResult.PendingAfterUncleanEnd, DeviceGenerationPolicy.Check(6, 5, 6));
        Assert.True(DeviceGenerationPolicy.IsAllowed(GenerationCheckResult.PendingAfterUncleanEnd));
    }

    [Test(Covers = "T34.15 metadata rollback / THREAT 3 cloning")]
    public static void Generation_OlderIsRollback_NewerIsForgery()
    {
        Assert.Equal(GenerationCheckResult.RollbackDetected, DeviceGenerationPolicy.Check(4, 5, 6));
        Assert.Equal(GenerationCheckResult.AheadOfServer, DeviceGenerationPolicy.Check(7, 5, 6));
        Assert.Equal(GenerationCheckResult.AheadOfServer, DeviceGenerationPolicy.Check(6, 5, null));
        Assert.False(DeviceGenerationPolicy.IsAllowed(GenerationCheckResult.RollbackDetected));
        Assert.False(DeviceGenerationPolicy.IsAllowed(GenerationCheckResult.AheadOfServer));
    }

    [Test]
    public static void Generation_InconsistentServerStateThrows() =>
        Assert.Throws<ArgumentException>(() => DeviceGenerationPolicy.Check(5, 5, 9));
}
