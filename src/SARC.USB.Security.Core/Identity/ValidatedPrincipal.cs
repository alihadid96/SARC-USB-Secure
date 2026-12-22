namespace SARC.USB.Security.Core.Identity;

/// <summary>How the server established the identity. Client-supplied claims are not a valid source.</summary>
public enum IdentityValidationSource
{
    /// <summary>User identity from a Kerberos/Negotiate token validated by the authorization server.</summary>
    ServerSideKerberos = 1,
}

/// <summary>
/// A user + computer identity that the authorization server has validated itself
/// (requirement 23: "Never trust client-provided usernames or department claims").
///
/// Group and department memberships are resolved server-side from AD by objectGUID
/// at evaluation time. The policy evaluator accepts only this type, so a code path
/// that tries to authorize from a client-reported name will not compile.
/// </summary>
public sealed class ValidatedPrincipal
{
    public DirectoryObjectId UserId { get; }
    public DirectoryObjectId ComputerId { get; }
    public IReadOnlySet<DirectoryObjectId> GroupIds { get; }
    public IReadOnlySet<DirectoryObjectId> DepartmentIds { get; }
    public IdentityValidationSource UserSource { get; }

    /// <summary>
    /// Thumbprint (SHA-256, hex) of the machine certificate presented on the mutually
    /// authenticated TLS channel. The computer identity is bound to this certificate.
    /// </summary>
    public string MachineCertificateSha256 { get; }

    private ValidatedPrincipal(
        DirectoryObjectId userId,
        DirectoryObjectId computerId,
        IReadOnlySet<DirectoryObjectId> groupIds,
        IReadOnlySet<DirectoryObjectId> departmentIds,
        IdentityValidationSource userSource,
        string machineCertificateSha256)
    {
        UserId = userId;
        ComputerId = computerId;
        GroupIds = groupIds;
        DepartmentIds = departmentIds;
        UserSource = userSource;
        MachineCertificateSha256 = machineCertificateSha256;
    }

    /// <summary>
    /// To be called only by the server-side identity validator after it has verified the
    /// user token, the mTLS machine certificate, and resolved memberships from AD.
    /// </summary>
    public static ValidatedPrincipal FromServerValidation(
        DirectoryObjectId userId,
        DirectoryObjectId computerId,
        IEnumerable<DirectoryObjectId> groupIds,
        IEnumerable<DirectoryObjectId> departmentIds,
        IdentityValidationSource userSource,
        string machineCertificateSha256)
    {
        ArgumentNullException.ThrowIfNull(groupIds);
        ArgumentNullException.ThrowIfNull(departmentIds);
        if (!Enum.IsDefined(userSource))
        {
            throw new ArgumentOutOfRangeException(nameof(userSource));
        }
        if (string.IsNullOrWhiteSpace(machineCertificateSha256) || machineCertificateSha256.Length != 64
            || !machineCertificateSha256.All(Uri.IsHexDigit))
        {
            throw new ArgumentException("A SHA-256 machine certificate thumbprint (64 hex characters) is required.", nameof(machineCertificateSha256));
        }

        return new ValidatedPrincipal(
            userId,
            computerId,
            new HashSet<DirectoryObjectId>(groupIds),
            new HashSet<DirectoryObjectId>(departmentIds),
            userSource,
            machineCertificateSha256.ToUpperInvariant());
    }
}
