using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Platform.Windows;

/// <summary>Which certificate templates identify the two SARC USB machine certificates (CertificateConfiguration.md §2).</summary>
public sealed record CertificateTemplateOptions
{
    /// <summary>Template OID of SARC-USB-MachineAuth, from AD CS (set in server-provided configuration).</summary>
    public required string MachineAuthTemplateOid { get; init; }

    /// <summary>Template OID of SARC-USB-KeyRelease.</summary>
    public required string KeyReleaseTemplateOid { get; init; }
}

/// <summary>
/// Collects <see cref="PlatformFacts"/> on the local Windows machine. Read-only: changes nothing.
/// Every probe is isolated; a probe that fails yields <c>null</c> ("could not be determined"), never a guess.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsReadinessProbe(CertificateTemplateOptions templates)
{
    private const string TemplateInfoOid = "1.3.6.1.4.1.311.21.7";

    public PlatformFacts Collect()
    {
        var (joined, domain) = Safe(ProbeDomain, (null, null));
        var (tpmPresent, tpmVersion) = Safe(ProbeTpm, (null, null));
        var (authPresent, authNotAfter) = Safe(() => FindCertificate(templates.MachineAuthTemplateOid), (null, null));
        var (krPresent, _) = Safe(() => FindCertificate(templates.KeyReleaseTemplateOid), (null, null));

        return new PlatformFacts
        {
            DomainJoined = joined,
            DomainName = domain,
            TpmPresent = tpmPresent,
            TpmMajorVersion = tpmVersion,
            PlatformCryptoProviderAvailable = Safe<bool?>(() => ProbePlatformCryptoProvider(), null),
            SecureBootEnabled = Safe<bool?>(ProbeSecureBoot, null),
            OsBuild = Safe<int?>(ProbeOsBuild, null),
            OsEdition = Safe<string?>(() => Registry.GetValue(CurrentVersionKey, "EditionID", null) as string, null),
            IsServerOs = Safe<bool?>(ProbeIsServer, null),
            MachineAuthCertificatePresent = authPresent,
            MachineAuthCertificateNotAfterUtc = authNotAfter,
            KeyReleaseCertificatePresent = krPresent,
            RemovableStorageDeniedForUsers = Safe<bool?>(ProbeUserUsbPolicy, null),
            RemovableStorageDeniedForComputer = Safe<bool?>(() => DenyAll(Registry.LocalMachine), null),
        };
    }

    // ── Domain: NetGetJoinInformation ─────────────────────────────────────────
    private static (bool?, string?) ProbeDomain()
    {
        int rc = NetGetJoinInformation(null, out var namePtr, out var status);
        if (rc != 0) { return (null, null); }
        try
        {
            const int NetSetupDomainName = 3;
            var name = Marshal.PtrToStringUni(namePtr);
            return (status == NetSetupDomainName, status == NetSetupDomainName ? name : null);
        }
        finally { _ = NetApiBufferFree(namePtr); }
    }

    // ── TPM: Tbsi_GetDeviceInfo ───────────────────────────────────────────────
    private static (bool?, int?) ProbeTpm()
    {
        const uint TbsSuccess = 0;
        const uint TbsTpmNotFound = 0x8028400F;
        var info = new TpmDeviceInfo();
        uint rc = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf<TpmDeviceInfo>(), ref info);
        if (rc == TbsTpmNotFound) { return (false, null); }
        if (rc != TbsSuccess) { return (null, null); }
        return (true, info.TpmVersion switch { 1 => 1, 2 => 2, _ => null });
    }

    // ── Platform Crypto Provider: NCryptOpenStorageProvider ──────────────────
    private static bool ProbePlatformCryptoProvider()
    {
        int rc = NCryptOpenStorageProvider(out var handle, "Microsoft Platform Crypto Provider", 0);
        if (rc != 0) { return false; }
        _ = NCryptFreeObject(handle);
        return true;
    }

    // ── Secure Boot and OS build: registry (read only) ───────────────────────
    private const string CurrentVersionKey = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    private static bool? ProbeSecureBoot() =>
        Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", null) is int v ? v == 1 : null;

    /// <summary>InstallationType is "Client" on Windows 10/11 and "Server" / "Server Core" on Windows Server.</summary>
    private static bool? ProbeIsServer() =>
        Registry.GetValue(CurrentVersionKey, "InstallationType", null) is string t ? t.StartsWith("Server", StringComparison.OrdinalIgnoreCase) : null;

    private static int? ProbeOsBuild() =>
        int.TryParse(Registry.GetValue(CurrentVersionKey, "CurrentBuildNumber", null) as string, out var b) ? b : null;

    // ── USB storage policy ("All Removable Storage classes: Deny all access" writes Deny_All = 1) ──
    private const string RemovableStoragePolicyKey = @"Software\Policies\Microsoft\Windows\RemovableStorageDevices";

    private static bool DenyAll(RegistryKey hive)
    {
        using var key = hive.OpenSubKey(RemovableStoragePolicyKey);
        return key?.GetValue("Deny_All") is int v && v == 1;
    }

    /// <summary>
    /// Checks every loaded user profile (works from the SYSTEM service and from the user's own client).
    /// Null when no user profile is loaded or readable.
    /// </summary>
    private static bool? ProbeUserUsbPolicy()
    {
        bool sawUser = false;
        foreach (var sid in Registry.Users.GetSubKeyNames())
        {
            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.EndsWith("_Classes", StringComparison.Ordinal)) { continue; }
            try
            {
                using var user = Registry.Users.OpenSubKey(sid);
                if (user is null) { continue; }
                sawUser = true;
                if (DenyAll(user)) { return true; }
            }
            catch (System.Security.SecurityException) { /* another user's hive: not readable from a user process */ }
        }
        return sawUser ? false : null;
    }

    // ── Certificates: LocalMachine\My, matched by AD CS template OID ──────────
    private static (bool?, DateTimeOffset?) FindCertificate(string templateOid)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        DateTimeOffset? best = null;
        foreach (var cert in store.Certificates)
        {
            using (cert)
            {
                if (!cert.HasPrivateKey || TemplateOid(cert) != templateOid) { continue; }
                var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                if (best is null || notAfter > best) { best = notAfter; }
            }
        }
        return (best is not null, best);
    }

    /// <summary>Parses the CertificateTemplate extension: SEQUENCE { templateID OID, major INTEGER, minor INTEGER OPTIONAL }.</summary>
    internal static string? TemplateOid(X509Certificate2 cert)
    {
        var ext = cert.Extensions[TemplateInfoOid];
        if (ext is null) { return null; }
        try
        {
            var reader = new AsnReader(ext.RawData, AsnEncodingRules.DER);
            return reader.ReadSequence().ReadObjectIdentifier();
        }
        catch (AsnContentException) { return null; }
    }

    private static T Safe<T>(Func<T> probe, T fallback)
    {
        try { return probe(); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return fallback;
        }
    }

    // ── Interop ───────────────────────────────────────────────────────────────
    [StructLayout(LayoutKind.Sequential)]
    private struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint TpmInterfaceType;
        public uint TpmImpRevision;
    }

    [LibraryImport("tbs.dll")]
    private static partial uint Tbsi_GetDeviceInfo(uint size, ref TpmDeviceInfo info);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetGetJoinInformation(string? server, out IntPtr name, out int status);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buffer);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NCryptOpenStorageProvider(out IntPtr provider, string providerName, uint flags);

    [LibraryImport("ncrypt.dll")]
    private static partial int NCryptFreeObject(IntPtr handle);
}
