using SARC.USB.Security.Core.Identity;

namespace SARC.USB.Security.Core.Authorization;

/// <summary>Access rights on a protected USB volume.</summary>
[Flags]
public enum AccessRights
{
    None = 0,
    Read = 1,
    Write = 2,
    ReadWrite = Read | Write,
}

public enum RuleEffect
{
    /// <summary>Grants the rule's rights.</summary>
    Allow = 1,

    /// <summary>Removes the rule's rights. Always wins over Allow (requirement 23).</summary>
    Deny = 2,
}

/// <summary>Who a rule applies to.</summary>
public enum SubjectKind
{
    User = 1,
    Computer = 2,
    Group = 3,
    Department = 4,
}

/// <summary>Which USB devices a rule applies to.</summary>
public enum DeviceScopeKind
{
    /// <summary>One registered device, identified by <see cref="AccessRule.DeviceId"/>.</summary>
    SpecificDevice = 1,

    /// <summary>Devices whose registered owner is the requesting user.</summary>
    OwnedByRequestingUser = 2,

    /// <summary>Any registered device.</summary>
    AnyRegisteredDevice = 3,
}

/// <summary>
/// One authorization rule, stored server-side. <see cref="ValidFromUtc"/> and
/// <see cref="ValidUntilUtc"/> are evaluated against the authorization server's clock,
/// never the client's (requirement 22: protection against local clock manipulation).
/// </summary>
public sealed record AccessRule
{
    public required Guid RuleId { get; init; }
    public required RuleEffect Effect { get; init; }
    public required SubjectKind SubjectKind { get; init; }
    public required DirectoryObjectId SubjectId { get; init; }
    public required DeviceScopeKind DeviceScope { get; init; }

    /// <summary>Required when <see cref="DeviceScope"/> is <see cref="DeviceScopeKind.SpecificDevice"/>.</summary>
    public Guid? DeviceId { get; init; }

    /// <summary>
    /// Allow: the rights granted. Deny: the rights removed.
    /// Deny Write turns read/write into read-only. Deny Read removes all access,
    /// because write access without read access is not supported.
    /// </summary>
    public required AccessRights Rights { get; init; }

    public DateTimeOffset? ValidFromUtc { get; init; }

    /// <summary>Set for temporary access (or a temporary denial).</summary>
    public DateTimeOffset? ValidUntilUtc { get; init; }

    public bool Enabled { get; init; } = true;

    /// <summary>Checks the rule is internally consistent. Invalid rules are refused at evaluation time.</summary>
    public bool IsWellFormed(out string? problem)
    {
        problem = null;
        if (RuleId == Guid.Empty) { problem = "RuleId is empty."; }
        else if (!Enum.IsDefined(Effect)) { problem = "Unknown effect."; }
        else if (!Enum.IsDefined(SubjectKind)) { problem = "Unknown subject kind."; }
        else if (!Enum.IsDefined(DeviceScope)) { problem = "Unknown device scope."; }
        else if (Rights == AccessRights.None || (Rights & ~AccessRights.ReadWrite) != 0) { problem = "Rights must be Read, Write or ReadWrite."; }
        else if (Effect == RuleEffect.Allow && Rights == AccessRights.Write) { problem = "Allow Write without Read is not supported."; }
        else if (DeviceScope == DeviceScopeKind.SpecificDevice && (DeviceId is null || DeviceId == Guid.Empty)) { problem = "SpecificDevice scope needs a DeviceId."; }
        else if (DeviceScope != DeviceScopeKind.SpecificDevice && DeviceId is not null) { problem = "DeviceId is only valid with SpecificDevice scope."; }
        else if (ValidFromUtc is { } from && ValidUntilUtc is { } until && until <= from) { problem = "ValidUntilUtc must be after ValidFromUtc."; }
        return problem is null;
    }
}

public enum DeviceLifecycleState
{
    Registered = 1,
    Active = 2,
    Suspended = 3,
    Revoked = 4,
    Retired = 5,
}

/// <summary>Server-side registration record for a protected USB device.</summary>
public sealed record DeviceRecord
{
    public required Guid DeviceId { get; init; }
    /// <summary>Null for a shared (department) USB with no single owner.</summary>
    public DirectoryObjectId? OwnerUserId { get; init; }
    public required DeviceLifecycleState State { get; init; }

    /// <summary>Current key version. A device presenting an older version is refused (rollback protection).</summary>
    public required int CurrentKeyVersion { get; init; }

    /// <summary>Maximum simultaneous sessions for this device across all workstations (requirement 26).</summary>
    public int MaxConcurrentSessions { get; init; } = 1;
}

/// <summary>
/// Server-side view of a workstation, built from the system database and a live AD lookup
/// by objectGUID at evaluation time (section 6, scenario D).
/// </summary>
public sealed record MachineRecord
{
    public required DirectoryObjectId ComputerId { get; init; }

    /// <summary>Revoked in the SARC USB Secure database.</summary>
    public required bool Revoked { get; init; }

    /// <summary>The AD computer account exists and is enabled.</summary>
    public required bool AdAccountEnabled { get; init; }

    /// <summary>Member (direct or nested) of the configured authorized-computers group.</summary>
    public required bool InAuthorizedComputerGroup { get; init; }
}

/// <summary>A session that the server currently considers active.</summary>
public sealed record ActiveSessionInfo(Guid SessionId, Guid DeviceId, DirectoryObjectId ComputerId);
