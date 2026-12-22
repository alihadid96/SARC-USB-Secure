using SARC.USB.Security.Core.Identity;

namespace SARC.USB.Security.API;

/// <summary>What Active Directory says about a computer account, looked up by objectGUID on every request.</summary>
public sealed record DirectoryComputer(bool Exists, bool Enabled, bool InAuthorizedComputerGroup, bool OperatingSystemSupported);

/// <summary>Active Directory lookups. Returns null when AD cannot be reached: the request is then denied (section 11).</summary>
public interface IDirectoryService
{
    DirectoryComputer? GetComputer(DirectoryObjectId computerObjectId);
}

/// <summary>A user identity established by the server itself (Kerberos), never from a client claim.</summary>
public sealed record UserIdentity(DirectoryObjectId UserId, IReadOnlyList<DirectoryObjectId> GroupIds, IReadOnlyList<DirectoryObjectId> DepartmentIds);

public interface IUserIdentityProvider
{
    /// <summary>Returns null when the user cannot be authenticated: the request is then denied.</summary>
    UserIdentity? Resolve(HttpContext context);
}

/// <summary>
/// Placeholder until the LDAP implementation is added (next step). It is not a mock: it answers
/// "AD unreachable", so every request is refused. The server logs a critical message at start-up.
/// </summary>
public sealed class DirectoryNotConfigured : IDirectoryService
{
    public DirectoryComputer? GetComputer(DirectoryObjectId computerObjectId) => null;
}

/// <summary>Placeholder until Kerberos (Negotiate) authentication is added. Refuses every request.</summary>
public sealed class UserIdentityNotConfigured : IUserIdentityProvider
{
    public UserIdentity? Resolve(HttpContext context) => null;
}
