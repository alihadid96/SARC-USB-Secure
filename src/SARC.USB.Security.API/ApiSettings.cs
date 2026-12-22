using System.Security.Cryptography.X509Certificates;

namespace SARC.USB.Security.API;

/// <summary>
/// Server settings (appsettings.json section "SarcUsbServer"). Never holds secrets: the TLS certificate and the
/// lease-signing key stay in the Windows key store and are referenced by thumbprint / name.
/// </summary>
public sealed class ApiSettings
{
    public string DatabasePath { get; set; } = "";
    public int HttpsPort { get; set; } = 8443;

    /// <summary>Listen on 127.0.0.1 only (tests).</summary>
    public bool LoopbackOnly { get; set; }

    /// <summary>Thumbprint of the server's TLS certificate in LocalMachine\My.</summary>
    public string ServerCertificateThumbprint { get; set; } = "";

    /// <summary>
    /// The SARC root (and issuing) CA certificates, as .cer files. Machine certificates must chain to one of these;
    /// the Windows trust store is deliberately not used, so a certificate from any other CA is refused.
    /// </summary>
    public List<string> TrustedCaCertificateFiles { get; set; } = [];

    /// <summary>"Online" in production. "NoCheck" is refused unless <see cref="AllowNoRevocationCheckForTesting"/> is set.</summary>
    public string RevocationMode { get; set; } = "Online";

    public bool AllowNoRevocationCheckForTesting { get; set; }

    /// <summary>
    /// Issuance-policy OIDs that AD CS puts in a certificate when TPM key attestation succeeded
    /// (EK certificate / EK public key modes). To be confirmed in the lab (CertificateConfiguration.md §3).
    /// The "user credentials" mode is deliberately not listed: it does not prove a TPM.
    /// </summary>
    public List<string> TpmAttestationPolicyOids { get; set; } = ["1.3.6.1.4.1.311.21.30", "1.3.6.1.4.1.311.21.31"];

    public int LeaseSeconds { get; set; } = 60;
    public int NonceRetentionMinutes { get; set; } = 10;

    /// <summary>Name of the non-exportable lease-signing key in the Windows key store.</summary>
    public string SigningKeyName { get; set; } = "SARC-USB-LeaseSigning-1";

    public X509RevocationMode ParsedRevocationMode => Enum.Parse<X509RevocationMode>(RevocationMode, ignoreCase: true);

    /// <summary>Fails start-up on any setting that would weaken security.</summary>
    public void Validate()
    {
        if (!Enum.TryParse<X509RevocationMode>(RevocationMode, true, out var mode))
        {
            throw new InvalidOperationException($"Unknown RevocationMode '{RevocationMode}'.");
        }
        if (mode == X509RevocationMode.NoCheck && !AllowNoRevocationCheckForTesting)
        {
            throw new InvalidOperationException("RevocationMode NoCheck is not allowed: revoked machine certificates would be accepted.");
        }
        if (TrustedCaCertificateFiles.Count == 0) { throw new InvalidOperationException("At least one trusted SARC CA certificate is required."); }
        if (LeaseSeconds < 10 || LeaseSeconds > 300) { throw new InvalidOperationException("LeaseSeconds must be between 10 and 300."); }
        if (NonceRetentionMinutes * 60 <= LeaseSeconds) { throw new InvalidOperationException("Nonces must be retained longer than a lease."); }
        if (HttpsPort is < 0 or > 65535) { throw new InvalidOperationException("Invalid HttpsPort."); }
    }
}
