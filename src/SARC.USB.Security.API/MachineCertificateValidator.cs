using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.API;

public sealed record CertificateCheck(
    bool ChainValid,
    bool WithinValidityPeriod,
    RevocationStatus Revocation,
    bool TpmAttestationPolicyPresent,
    string ThumbprintSha256,
    IReadOnlyList<string> Problems);

/// <summary>
/// Validates a workstation's machine certificate (section 6, CertificateConfiguration.md §5):
/// chain to a <b>pinned</b> SARC CA (custom trust, never the Windows store), client-authentication EKU,
/// validity period against the server clock, revocation (unknown ⇒ failure), and TPM attestation policy OIDs.
/// </summary>
public sealed class MachineCertificateValidator
{
    private const string ClientAuthEku = "1.3.6.1.5.5.7.3.2";
    private const string CertificatePoliciesOid = "2.5.29.32";

    private readonly X509Certificate2Collection _roots = [];
    private readonly X509Certificate2Collection _intermediates = [];
    private readonly X509RevocationMode _revocationMode;
    private readonly HashSet<string> _tpmPolicyOids;

    public MachineCertificateValidator(IEnumerable<X509Certificate2> trustedCas, X509RevocationMode revocationMode, IEnumerable<string> tpmPolicyOids)
    {
        ArgumentNullException.ThrowIfNull(trustedCas);
        foreach (var ca in trustedCas)
        {
            if (ca.SubjectName.RawData.AsSpan().SequenceEqual(ca.IssuerName.RawData)) { _roots.Add(ca); }
            else { _intermediates.Add(ca); }
        }
        if (_roots.Count == 0) { throw new ArgumentException("At least one self-signed root CA is required.", nameof(trustedCas)); }
        _revocationMode = revocationMode;
        _tpmPolicyOids = new HashSet<string>(tpmPolicyOids ?? [], StringComparer.Ordinal);
    }

    public CertificateCheck Validate(X509Certificate2 certificate, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var problems = new List<string>();
        bool chainValid = true, withinValidity = true;
        var revocation = RevocationStatus.Good; // NoCheck is only reachable in tests (ApiSettings.Validate)

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(_roots);
        chain.ChainPolicy.ExtraStore.AddRange(_intermediates);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthEku));
        chain.ChainPolicy.RevocationMode = _revocationMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationTime = nowUtc.UtcDateTime;
        chain.ChainPolicy.VerificationTimeIgnored = false;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);

        bool built = chain.Build(certificate);
        foreach (var status in chain.ChainStatus)
        {
            var flag = status.Status;
            if (flag == X509ChainStatusFlags.NoError) { continue; }
            if (flag.HasFlag(X509ChainStatusFlags.NotTimeValid)) { withinValidity = false; problems.Add("Certificate is expired or not yet valid."); }
            if (flag.HasFlag(X509ChainStatusFlags.Revoked)) { revocation = RevocationStatus.Revoked; problems.Add("Certificate is revoked."); }
            if (flag.HasFlag(X509ChainStatusFlags.RevocationStatusUnknown) || flag.HasFlag(X509ChainStatusFlags.OfflineRevocation))
            {
                if (revocation != RevocationStatus.Revoked) { revocation = RevocationStatus.Unknown; }
                problems.Add("Revocation status could not be checked.");
            }
            var other = flag & ~(X509ChainStatusFlags.NotTimeValid | X509ChainStatusFlags.Revoked |
                                  X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation);
            if (other != X509ChainStatusFlags.NoError) { chainValid = false; problems.Add($"Chain error: {other}."); }
        }
        if (!built && chainValid && withinValidity && revocation == RevocationStatus.Good)
        {
            chainValid = false; // never accept a chain that did not build, whatever the status list says
            problems.Add("Certificate chain could not be built.");
        }

        // The chain must end at one of OUR roots (CustomRootTrust guarantees it; checked again explicitly).
        if (chainValid)
        {
            var top = chain.ChainElements[^1].Certificate;
            if (!_roots.Cast<X509Certificate2>().Any(r => r.RawData.AsSpan().SequenceEqual(top.RawData)))
            {
                chainValid = false;
                problems.Add("Certificate does not chain to a SARC CA.");
            }
        }

        return new CertificateCheck(chainValid, withinValidity, revocation, HasTpmPolicy(certificate),
            certificate.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant(), problems);
    }

    private bool HasTpmPolicy(X509Certificate2 cert)
    {
        var ext = cert.Extensions[CertificatePoliciesOid];
        if (ext is null || _tpmPolicyOids.Count == 0) { return false; }
        try
        {
            var seq = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
            while (seq.HasData)
            {
                var info = seq.ReadSequence();
                if (_tpmPolicyOids.Contains(info.ReadObjectIdentifier())) { return true; }
            }
        }
        catch (AsnContentException) { return false; }
        return false;
    }
}
