namespace SARC.USB.Security.Core.Trust;

/// <summary>Endpoint trust levels (requirement 24). Ordered from weakest to strongest.</summary>
public enum EndpointTrustLevel
{
    Untrusted = 0,
    Compatibility = 1,
    Strict = 2,
}

/// <summary>Tri-state for posture signals that cannot always be verified reliably.</summary>
public enum PostureSignal
{
    /// <summary>No reliable verification is available. Not treated as a pass or a fail.</summary>
    NotVerifiable = 0,
    VerifiedGood = 1,
    VerifiedBad = 2,
}

/// <summary>Result of the server's certificate revocation check (CRL / OCSP).</summary>
public enum RevocationStatus
{
    /// <summary>Revocation could not be determined (CRL/OCSP unreachable or stale). Treated as a failure.</summary>
    Unknown = 0,
    Good = 1,
    Revoked = 2,
}

/// <summary>
/// Results of checks carried out by the server's verifiers (certificate chain/revocation
/// validator, TPM key-attestation verifier, OS-version policy, health attestation).
/// This type only carries their verdicts; it does not perform the checks.
/// Nothing in here may come from client self-reporting. Active Directory account and group
/// checks are made separately by the access policy evaluator (see MachineRecord).
/// </summary>
public sealed record EndpointEvidence
{
    /// <summary>Chain builds to the pinned SARC issuing CA, with the correct EKU and template.</summary>
    public required bool CertificateChainValid { get; init; }

    /// <summary>Server time is within NotBefore/NotAfter.</summary>
    public required bool CertificateWithinValidityPeriod { get; init; }

    /// <summary>Unknown is a failure: no access if revocation cannot be checked (fail closed).</summary>
    public required RevocationStatus CertificateRevocation { get; init; }

    public required bool PrivateKeyIsTpm20NonExportable { get; init; }
    public required bool TpmKeyAttestationVerified { get; init; }
    public required bool OperatingSystemSupportedAndPatched { get; init; }
    public PostureSignal SecureBoot { get; init; } = PostureSignal.NotVerifiable;
    public PostureSignal EndpointSecurityHealth { get; init; } = PostureSignal.NotVerifiable;

    /// <summary>SHA-256 thumbprint of the machine certificate presented.</summary>
    public required string MachineCertificateSha256 { get; init; }
}

/// <summary>
/// An explicit, time-limited approval for one machine to run at COMPATIBILITY level
/// with a software-protected certificate. Bound to the certificate thumbprint so that
/// re-enrolling the machine with a new certificate voids the approval.
/// </summary>
public sealed record CompatibilityApproval
{
    public required string MachineCertificateSha256 { get; init; }
    public required DateTimeOffset ApprovedUntilUtc { get; init; }

    /// <summary>Reference to the documented security exception (ticket / register entry).</summary>
    public required string SecurityExceptionReference { get; init; }

    /// <summary>Reference to the extra endpoint controls required for this machine.</summary>
    public required string AdditionalControlsReference { get; init; }

    public required string ApprovedBy { get; init; }
}

/// <summary>Organization-wide endpoint trust policy. STRICT is the default.</summary>
public sealed record EndpointTrustPolicy
{
    /// <summary>The lowest level allowed to unlock. Defaults to STRICT (requirement 24).</summary>
    public EndpointTrustLevel MinimumLevel { get; init; } = EndpointTrustLevel.Strict;

    /// <summary>The longest a compatibility approval may last, whatever the approval says.</summary>
    public TimeSpan MaxCompatibilityApproval { get; init; } = TimeSpan.FromDays(30);
}

public sealed record EndpointTrustResult(EndpointTrustLevel Level, bool MeetsPolicy, IReadOnlyList<string> Reasons, DateTimeOffset? ValidUntilUtc);

/// <summary>
/// Decides an endpoint's trust level. It never lowers the policy's minimum level on its own
/// ("Never silently downgrade endpoint trust requirements"): a machine below the minimum is refused.
/// </summary>
public static class EndpointTrustEvaluator
{
    public static EndpointTrustResult Evaluate(
        EndpointEvidence evidence,
        CompatibilityApproval? approval,
        EndpointTrustPolicy policy,
        DateTimeOffset serverNowUtc)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        ArgumentNullException.ThrowIfNull(policy);
        var reasons = new List<string>();

        // Checks that apply at every level.
        bool baseline = true;
        if (!evidence.CertificateChainValid) { reasons.Add("Machine certificate chain is not valid."); baseline = false; }
        if (!evidence.CertificateWithinValidityPeriod) { reasons.Add("Machine certificate is expired or not yet valid."); baseline = false; }
        if (evidence.CertificateRevocation == RevocationStatus.Revoked) { reasons.Add("Machine certificate is revoked."); baseline = false; }
        else if (evidence.CertificateRevocation != RevocationStatus.Good) { reasons.Add("Machine certificate revocation status could not be verified."); baseline = false; }
        if (!evidence.OperatingSystemSupportedAndPatched) { reasons.Add("Operating system is unsupported or not patched."); baseline = false; }
        if (evidence.SecureBoot == PostureSignal.VerifiedBad) { reasons.Add("Secure Boot verified as disabled."); baseline = false; }
        if (evidence.EndpointSecurityHealth == PostureSignal.VerifiedBad) { reasons.Add("Endpoint security health verified as failing."); baseline = false; }

        if (!baseline)
        {
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        if (evidence.PrivateKeyIsTpm20NonExportable && evidence.TpmKeyAttestationVerified)
        {
            reasons.Add("TPM 2.0 non-exportable key with verified attestation.");
            return Result(EndpointTrustLevel.Strict, policy, reasons, null);
        }

        reasons.Add(evidence.PrivateKeyIsTpm20NonExportable
            ? "TPM key attestation was not verified."
            : "Machine key is not TPM-protected.");

        if (approval is null)
        {
            reasons.Add("No compatibility approval exists for this machine.");
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        if (!string.Equals(approval.MachineCertificateSha256, evidence.MachineCertificateSha256, StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add("Compatibility approval is bound to a different certificate.");
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        if (string.IsNullOrWhiteSpace(approval.SecurityExceptionReference)
            || string.IsNullOrWhiteSpace(approval.AdditionalControlsReference)
            || string.IsNullOrWhiteSpace(approval.ApprovedBy))
        {
            reasons.Add("Compatibility approval lacks documented exception, controls or approver.");
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        if (approval.ApprovedUntilUtc <= serverNowUtc)
        {
            reasons.Add("Compatibility approval has expired.");
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        if (approval.ApprovedUntilUtc - serverNowUtc > policy.MaxCompatibilityApproval)
        {
            reasons.Add("Compatibility approval exceeds the maximum allowed duration.");
            return Result(EndpointTrustLevel.Untrusted, policy, reasons, null);
        }

        reasons.Add($"Explicit compatibility approval ({approval.SecurityExceptionReference}).");
        return Result(EndpointTrustLevel.Compatibility, policy, reasons, approval.ApprovedUntilUtc);
    }

    private static EndpointTrustResult Result(EndpointTrustLevel level, EndpointTrustPolicy policy, List<string> reasons, DateTimeOffset? until)
    {
        bool meets = level != EndpointTrustLevel.Untrusted && level >= policy.MinimumLevel;
        if (!meets && level != EndpointTrustLevel.Untrusted)
        {
            reasons.Add($"Endpoint level {level} is below the policy minimum {policy.MinimumLevel}.");
        }
        return new EndpointTrustResult(level, meets, reasons, until);
    }
}
