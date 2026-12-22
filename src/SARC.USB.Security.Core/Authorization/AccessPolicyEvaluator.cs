using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.Core.Authorization;

public enum DecisionReason
{
    Granted = 0,
    NoMatchingAllowRule,
    ExplicitDeny,
    DeviceNotRegistered,
    DeviceNotActive,
    DeviceRevoked,
    MachineNotRegistered,
    MachineRevoked,
    MachineAccountDisabled,
    MachineNotInAuthorizedGroup,
    MachineIdentityMismatch,
    EndpointTrustInsufficient,
    KeyVersionMismatch,
    ConcurrentSessionLimit,
    MalformedRule,
}

/// <summary>Everything the server needs to decide one authorization request.</summary>
public sealed record AccessRequestContext
{
    public required ValidatedPrincipal Principal { get; init; }
    public required Guid DeviceId { get; init; }

    /// <summary>Key version read from the device's authenticated metadata.</summary>
    public required int PresentedKeyVersion { get; init; }

    /// <summary>The session this request is for. Excluded from the concurrent-session count.</summary>
    public required Guid SessionId { get; init; }

    public required EndpointTrustResult EndpointTrust { get; init; }
    public required DateTimeOffset ServerNowUtc { get; init; }
}

public sealed record AccessDecision
{
    public required AccessRights Rights { get; init; }
    public required DecisionReason Reason { get; init; }
    public required IReadOnlyList<Guid> MatchedAllowRules { get; init; }
    public required IReadOnlyList<Guid> MatchedDenyRules { get; init; }

    /// <summary>
    /// Server time after which this decision must not be relied on: the earliest end of a
    /// temporary rule or compatibility approval that contributed. Leases are capped to it.
    /// </summary>
    public DateTimeOffset? NotAfterUtc { get; init; }

    /// <summary>True when the request looks like a cloned device (requirement 26). Raise an alert.</summary>
    public bool SuspectedClone { get; init; }

    public bool IsGranted => Rights != AccessRights.None;

    internal static AccessDecision Denied(DecisionReason reason, bool suspectedClone = false) => new()
    {
        Rights = AccessRights.None,
        Reason = reason,
        MatchedAllowRules = [],
        MatchedDenyRules = [],
        SuspectedClone = suspectedClone,
    };
}

/// <summary>
/// Deny-by-default rule evaluation (requirement 23).
/// Order: device and machine state, endpoint trust, key version, concurrency limit, then rules.
/// Any matching Deny removes its rights regardless of how many Allow rules match.
/// </summary>
public sealed class AccessPolicyEvaluator
{
    private readonly IReadOnlyList<AccessRule> _rules;

    public AccessPolicyEvaluator(IEnumerable<AccessRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _rules = rules.ToList();
    }

    public AccessDecision Evaluate(
        AccessRequestContext request,
        DeviceRecord? device,
        MachineRecord? machine,
        IEnumerable<ActiveSessionInfo> activeSessions)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(activeSessions);
        var principal = request.Principal;

        if (device is null || device.DeviceId != request.DeviceId) { return AccessDecision.Denied(DecisionReason.DeviceNotRegistered); }
        if (device.State == DeviceLifecycleState.Revoked) { return AccessDecision.Denied(DecisionReason.DeviceRevoked); }
        if (device.State != DeviceLifecycleState.Active) { return AccessDecision.Denied(DecisionReason.DeviceNotActive); }

        if (machine is null) { return AccessDecision.Denied(DecisionReason.MachineNotRegistered); }
        if (machine.ComputerId != principal.ComputerId) { return AccessDecision.Denied(DecisionReason.MachineIdentityMismatch); }
        if (machine.Revoked) { return AccessDecision.Denied(DecisionReason.MachineRevoked); }
        if (!machine.AdAccountEnabled) { return AccessDecision.Denied(DecisionReason.MachineAccountDisabled); }
        if (!machine.InAuthorizedComputerGroup) { return AccessDecision.Denied(DecisionReason.MachineNotInAuthorizedGroup); }

        if (!request.EndpointTrust.MeetsPolicy) { return AccessDecision.Denied(DecisionReason.EndpointTrustInsufficient); }

        // An older key version suggests restored/rolled-back metadata or a stale clone.
        if (request.PresentedKeyVersion != device.CurrentKeyVersion)
        {
            return AccessDecision.Denied(DecisionReason.KeyVersionMismatch, suspectedClone: request.PresentedKeyVersion < device.CurrentKeyVersion);
        }

        var otherSessions = activeSessions.Where(s => s.DeviceId == device.DeviceId && s.SessionId != request.SessionId).ToList();
        if (otherSessions.Count >= Math.Max(1, device.MaxConcurrentSessions))
        {
            bool elsewhere = otherSessions.Any(s => s.ComputerId != principal.ComputerId);
            return AccessDecision.Denied(DecisionReason.ConcurrentSessionLimit, suspectedClone: elsewhere);
        }

        var allowRights = AccessRights.None;
        var denyRights = AccessRights.None;
        var allowIds = new List<Guid>();
        var denyIds = new List<Guid>();
        DateTimeOffset? notAfter = request.EndpointTrust.ValidUntilUtc;

        foreach (var rule in _rules)
        {
            if (!rule.IsWellFormed(out _))
            {
                // Fail closed: a corrupt rule set must not be partially applied.
                return AccessDecision.Denied(DecisionReason.MalformedRule);
            }
            if (!rule.Enabled || !IsInTimeWindow(rule, request.ServerNowUtc)) { continue; }
            if (!SubjectMatches(rule, principal) || !DeviceMatches(rule, device, principal)) { continue; }

            if (rule.Effect == RuleEffect.Deny)
            {
                denyRights |= rule.Rights;
                denyIds.Add(rule.RuleId);
            }
            else
            {
                allowRights |= rule.Rights;
                allowIds.Add(rule.RuleId);
                if (rule.ValidUntilUtc is { } until && (notAfter is null || until < notAfter)) { notAfter = until; }
            }
        }

        // Denying Read removes everything: write without read is not supported.
        if ((denyRights & AccessRights.Read) != 0) { denyRights = AccessRights.ReadWrite; }
        var effective = allowRights & ~denyRights;
        if ((effective & AccessRights.Read) == 0) { effective = AccessRights.None; }

        DecisionReason reason = effective != AccessRights.None
            ? DecisionReason.Granted
            : denyIds.Count > 0 ? DecisionReason.ExplicitDeny : DecisionReason.NoMatchingAllowRule;

        return new AccessDecision
        {
            Rights = effective,
            Reason = reason,
            MatchedAllowRules = allowIds,
            MatchedDenyRules = denyIds,
            NotAfterUtc = effective == AccessRights.None ? null : notAfter,
        };
    }

    private static bool IsInTimeWindow(AccessRule rule, DateTimeOffset now) =>
        (rule.ValidFromUtc is null || now >= rule.ValidFromUtc) &&
        (rule.ValidUntilUtc is null || now < rule.ValidUntilUtc);

    private static bool SubjectMatches(AccessRule rule, ValidatedPrincipal p) => rule.SubjectKind switch
    {
        SubjectKind.User => rule.SubjectId == p.UserId,
        SubjectKind.Computer => rule.SubjectId == p.ComputerId,
        SubjectKind.Group => p.GroupIds.Contains(rule.SubjectId),
        SubjectKind.Department => p.DepartmentIds.Contains(rule.SubjectId),
        _ => false,
    };

    private static bool DeviceMatches(AccessRule rule, DeviceRecord device, ValidatedPrincipal p) => rule.DeviceScope switch
    {
        DeviceScopeKind.SpecificDevice => rule.DeviceId == device.DeviceId,
        DeviceScopeKind.OwnedByRequestingUser => device.OwnerUserId is { } owner && owner == p.UserId,
        DeviceScopeKind.AnyRegisteredDevice => true,
        _ => false,
    };
}
