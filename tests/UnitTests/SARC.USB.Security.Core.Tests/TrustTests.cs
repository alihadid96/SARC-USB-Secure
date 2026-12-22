using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.Core.Tests;

public static class TrustTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
    private static readonly EndpointTrustPolicy Default = new();

    private static EndpointEvidence Good() => new()
    {
        CertificateChainValid = true, CertificateWithinValidityPeriod = true, CertificateRevocation = RevocationStatus.Good,
        PrivateKeyIsTpm20NonExportable = true, TpmKeyAttestationVerified = true,
        OperatingSystemSupportedAndPatched = true, MachineCertificateSha256 = Ids.Thumb,
    };

    private static EndpointEvidence Software() => Good() with { PrivateKeyIsTpm20NonExportable = false, TpmKeyAttestationVerified = false };

    private static CompatibilityApproval Approval(DateTimeOffset? until = null, string? thumb = null) => new()
    {
        MachineCertificateSha256 = thumb ?? Ids.Thumb, ApprovedUntilUtc = until ?? Now.AddDays(7),
        SecurityExceptionReference = "SEC-EXC-0042", AdditionalControlsReference = "CTRL-EDR-ISOLATED", ApprovedBy = "it-security-lead",
    };

    [Test(Covers = "REQ-24 STRICT default")]
    public static void DefaultPolicyIsStrict() => Assert.Equal(EndpointTrustLevel.Strict, Default.MinimumLevel);

    [Test(Covers = "REQ-24 STRICT")]
    public static void FullEvidence_IsStrict()
    {
        var r = EndpointTrustEvaluator.Evaluate(Good(), null, Default, Now);
        Assert.Equal(EndpointTrustLevel.Strict, r.Level);
        Assert.True(r.MeetsPolicy);
    }

    [Test(Covers = "REQ-24 no silent downgrade")]
    public static void SoftwareKeyWithApproval_IsCompatibility_ButRefusedUnderStrictPolicy()
    {
        var r = EndpointTrustEvaluator.Evaluate(Software(), Approval(), Default, Now);
        Assert.Equal(EndpointTrustLevel.Compatibility, r.Level);
        Assert.False(r.MeetsPolicy, "A STRICT policy must not accept a COMPATIBILITY endpoint.");
    }

    [Test(Covers = "REQ-24 COMPATIBILITY")]
    public static void SoftwareKeyWithApproval_AcceptedWhenPolicyAllowsCompatibility()
    {
        var policy = Default with { MinimumLevel = EndpointTrustLevel.Compatibility };
        var r = EndpointTrustEvaluator.Evaluate(Software(), Approval(), policy, Now);
        Assert.True(r.MeetsPolicy);
        Assert.Equal(Now.AddDays(7), r.ValidUntilUtc);
    }

    [Test(Covers = "REQ-24 COMPATIBILITY needs explicit approval")]
    public static void SoftwareKeyWithoutApproval_IsUntrusted()
    {
        var policy = Default with { MinimumLevel = EndpointTrustLevel.Compatibility };
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software(), null, policy, Now).Level);
    }

    [Test(Covers = "REQ-24 time-limited approval")]
    public static void ExpiredOrOverlongOrMisboundApproval_IsUntrusted()
    {
        var policy = Default with { MinimumLevel = EndpointTrustLevel.Compatibility };
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software(), Approval(until: Now), policy, Now).Level);
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software(), Approval(until: Now.AddDays(90)), policy, Now).Level);
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software(), Approval(thumb: new string('C', 64)), policy, Now).Level);
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software(), Approval() with { SecurityExceptionReference = " " }, policy, Now).Level);
    }

    [Test(Covers = "REQ-24 TPM attestation required")]
    public static void TpmKeyWithoutVerifiedAttestation_IsNotStrict() =>
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Good() with { TpmKeyAttestationVerified = false }, null, Default, Now).Level);

    [Test(Covers = "REQ-24 / REQ-31 unpatched OS rejected")]
    public static void UnpatchedOs_IsUntrustedEvenWithApproval()
    {
        var policy = Default with { MinimumLevel = EndpointTrustLevel.Compatibility };
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Software() with { OperatingSystemSupportedAndPatched = false }, Approval(), policy, Now).Level);
    }

    [Test(Covers = "REQ-24 Secure Boot where verifiable")]
    public static void SecureBoot_OnlyVerifiedBadFails()
    {
        Assert.Equal(EndpointTrustLevel.Strict, EndpointTrustEvaluator.Evaluate(Good() with { SecureBoot = PostureSignal.NotVerifiable }, null, Default, Now).Level);
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Good() with { SecureBoot = PostureSignal.VerifiedBad }, null, Default, Now).Level);
    }

    [Test(Covers = "Scenario G / AT-06 no valid certificate")]
    public static void InvalidChain_IsUntrusted() =>
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Good() with { CertificateChainValid = false }, null, Default, Now).Level);

    [Test(Covers = "Scenario G expired certificate")]
    public static void ExpiredCertificate_IsUntrusted() =>
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Good() with { CertificateWithinValidityPeriod = false }, null, Default, Now).Level);

    [Test(Covers = "Scenario G / AT-07 revoked certificate")]
    public static void RevokedCertificate_IsUntrusted() =>
        Assert.Equal(EndpointTrustLevel.Untrusted, EndpointTrustEvaluator.Evaluate(Good() with { CertificateRevocation = RevocationStatus.Revoked }, null, Default, Now).Level);

    [Test(Covers = "T34.20 revocation infrastructure failure fails closed")]
    public static void UnknownRevocationStatus_IsUntrusted()
    {
        var r = EndpointTrustEvaluator.Evaluate(Good() with { CertificateRevocation = RevocationStatus.Unknown }, null, Default, Now);
        Assert.Equal(EndpointTrustLevel.Untrusted, r.Level);
        Assert.False(r.MeetsPolicy);
    }
}
