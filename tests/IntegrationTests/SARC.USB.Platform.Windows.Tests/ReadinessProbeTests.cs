using SARC.USB.Platform.Windows;
using SARC.USB.Security.Core.Readiness;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Platform.Windows.Tests;

/// <summary>
/// Runs the real readiness probe. On GitHub's Windows machines this is the first execution on Windows:
/// not domain-joined, no SARC certificates, TPM state depends on the VM. On Linux the probe cannot run;
/// the test says so instead of pretending to pass a Windows check.
/// </summary>
public static class ReadinessProbeTests
{
    private static readonly CertificateTemplateOptions Templates = new()
    {
        MachineAuthTemplateOid = "1.3.6.1.4.1.311.21.8.0.0.0.0.1",
        KeyReleaseTemplateOid = "1.3.6.1.4.1.311.21.8.0.0.0.0.2",
    };

    [Test(Covers = "ADR-0006: probe runs on real Windows and reports every check")]
    public static void Probe_CollectsFactsAndEvaluates()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("      NOT RUN: Windows-only probe (this machine is not Windows).");
            return;
        }

        var facts = new WindowsReadinessProbe(Templates).Collect();
        Assert.True(facts.OsBuild is not null, "OS build must be readable on Windows.");
        Assert.True(facts.DomainJoined is not null, "Domain join state must be readable on Windows.");
        Assert.True(facts.MachineAuthCertificatePresent is not null, "Certificate store must be readable.");

        var report = ReadinessEvaluator.Evaluate(facts, new ReadinessOptions(), DateTimeOffset.UtcNow);
        Console.WriteLine($"      Facts: OS build {facts.OsBuild} ({facts.OsEdition}), domain joined {facts.DomainJoined}, " +
                          $"TPM present {Show(facts.TpmPresent)} v{Show(facts.TpmMajorVersion)}, PCP {Show(facts.PlatformCryptoProviderAvailable)}, " +
                          $"Secure Boot {Show(facts.SecureBootEnabled)}");
        foreach (var c in report.Checks)
        {
            Console.WriteLine($"      [{c.Status,-7}] {c.Id,-10} {c.MessageEn}");
        }
        Console.WriteLine($"      Verdict: {report.Verdict}");
        Assert.Equal(8, report.Checks.Count);
    }

    private static string Show<T>(T? v) where T : struct => v?.ToString() ?? "unknown";
}
