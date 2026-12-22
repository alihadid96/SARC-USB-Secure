namespace SARC.USB.Security.Core.Identity;

/// <summary>
/// Stable Active Directory object identifier (the AD <c>objectGUID</c>).
/// Requirement 23: authorization uses stable AD object identifiers, never names.
/// objectGUID survives renames, moves between OUs and cross-domain migration,
/// whereas sAMAccountName, display names and (on migration) SIDs can change.
/// </summary>
public readonly record struct DirectoryObjectId
{
    public Guid Value { get; }

    public DirectoryObjectId(Guid value)
    {
        if (value == Guid.Empty)
        {
            throw new ArgumentException("An empty GUID is not a valid directory object identifier.", nameof(value));
        }
        Value = value;
    }

    public static DirectoryObjectId Parse(string text) => new(Guid.Parse(text));

    public override string ToString() => Value.ToString("D");
}
