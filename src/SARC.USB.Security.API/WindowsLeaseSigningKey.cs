using System.Runtime.Versioning;
using System.Security.Cryptography;
using SARC.USB.Security.Core.Leases;

namespace SARC.USB.Security.API;

/// <summary>
/// Production lease-signing key: ECDSA P-256 kept by Windows (CNG Software Key Storage Provider) as a
/// <b>non-exportable machine key</b>. The private key never leaves Windows key isolation (KeyManagement.md §4).
/// Created on first start; the public key is exported once for pinning in the client configuration.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsLeaseSigningKey
{
    public static EcdsaLeaseSigner LoadOrCreate(string keyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        CngKey key = CngKey.Exists(keyName, provider, CngKeyOpenOptions.MachineKey)
            ? CngKey.Open(keyName, provider, CngKeyOpenOptions.MachineKey)
            : CngKey.Create(CngAlgorithm.ECDsaP256, keyName, new CngKeyCreationParameters
            {
                Provider = provider,
                KeyCreationOptions = CngKeyCreationOptions.MachineKey,
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
            });
        if (key.ExportPolicy != CngExportPolicies.None)
        {
            key.Dispose();
            throw new CryptographicException($"Signing key '{keyName}' is exportable; refusing to use it.");
        }
        return new EcdsaLeaseSigner(keyName, new ECDsaCng(key));
    }

    /// <summary>Public key (SubjectPublicKeyInfo, base64) for pinning on workstations.</summary>
    public static string ExportPublicKey(string keyName)
    {
        using var signer = LoadOrCreate(keyName);
        using var key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        using var ecdsa = new ECDsaCng(key);
        return Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
    }
}
