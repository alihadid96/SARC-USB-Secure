namespace SARC.USB.Security.Core.Identity;

/// <summary>One configured AD security group: the name admins see, and the objectGUID used for checks.</summary>
public sealed record ConfiguredGroup(string DisplayName, DirectoryObjectId ObjectId);

/// <summary>
/// Server-side group configuration (section 6). Group names are not hard-coded anywhere else:
/// administrators set them in secure server configuration, the server resolves each name to its
/// objectGUID once, and all checks use the objectGUID so a rename cannot silently break or widen access.
/// The section 6 names are only the suggested defaults for setup.
/// </summary>
public sealed record UsbSecurityGroupOptions
{
    public static readonly string DefaultAuthorizedComputers = "SARC-USB-Authorized-Computers";
    public static readonly string DefaultAdministrators = "SARC-USB-Administrators";
    public static readonly string DefaultRecoveryAdministrators = "SARC-USB-Recovery-Administrators";
    public static readonly string DefaultAuditors = "SARC-USB-Auditors";

    public required ConfiguredGroup AuthorizedComputers { get; init; }
    public required ConfiguredGroup Administrators { get; init; }
    public required ConfiguredGroup RecoveryAdministrators { get; init; }
    public required ConfiguredGroup Auditors { get; init; }

    /// <summary>
    /// Fails if any group is missing or two roles share a group. Sharing would merge duties that
    /// sections 10 and 32 require to stay separate (e.g. administrators approving their own recovery).
    /// </summary>
    public void Validate()
    {
        var all = new[] { AuthorizedComputers, Administrators, RecoveryAdministrators, Auditors };
        if (all.Any(g => g is null || string.IsNullOrWhiteSpace(g.DisplayName)))
        {
            throw new InvalidOperationException("Every USB security group must be configured with a name.");
        }
        if (all.Select(g => g.ObjectId).Distinct().Count() != all.Length)
        {
            throw new InvalidOperationException("Each role must use a different AD group.");
        }
    }
}
