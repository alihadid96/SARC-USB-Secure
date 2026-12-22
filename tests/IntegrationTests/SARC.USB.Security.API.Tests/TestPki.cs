using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SARC.USB.Security.API.Tests;

/// <summary>
/// A throw-away certificate authority for tests. Every certificate is re-imported from PKCS#12 so its private key
/// is usable by SChannel on Windows (ephemeral keys are not).
/// </summary>
internal sealed class TestPki : IDisposable
{
    public const string TpmPolicyOid = "1.3.6.1.4.1.311.21.30";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public X509Certificate2 RootCa { get; }
    private readonly string _name;

    public TestPki(string name)
    {
        _name = name;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={name} Root CA", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        RootCa = Reload(req.CreateSelfSigned(Now.AddYears(-1), Now.AddYears(5)));
    }

    /// <summary>Public part only, as a workstation or server would pin it.</summary>
    public X509Certificate2 RootPublic => X509CertificateLoader.LoadCertificate(RootCa.RawData);

    public X509Certificate2 IssueMachineCertificate(string host, bool tpmPolicy = true, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, bool clientAuth = true, string? policyOid = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(clientAuth ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.4")], false));
        if (policyOid is not null) { req.CertificateExtensions.Add(PolicyExtension(policyOid)); }
        else if (tpmPolicy) { req.CertificateExtensions.Add(PolicyExtension(TpmPolicyOid)); }
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var issued = req.Create(RootCa, notBefore ?? Now.AddDays(-1), notAfter ?? Now.AddDays(300), serial);
        return Reload(issued.CopyWithPrivateKey(key));
    }

    public static X509Certificate2 CreateServerCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        return Reload(req.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(30)));
    }

    private static X509Extension PolicyExtension(string oid)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(oid);
        }
        return new X509Extension("2.5.29.32", w.Encode(), false);
    }

    private static X509Certificate2 Reload(X509Certificate2 cert)
    {
        using (cert)
        {
            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12, ""), "", X509KeyStorageFlags.Exportable);
        }
    }

    public void Dispose() => RootCa.Dispose();

    public override string ToString() => _name;
}
