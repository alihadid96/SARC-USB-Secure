using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.Core.Tests;

public static class PolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);

    private static DeviceRecord Device(DeviceLifecycleState state = DeviceLifecycleState.Active, int keyVersion = 3, DirectoryObjectId? owner = null, int maxSessions = 1) => new()
    {
        DeviceId = Ids.Device1, OwnerUserId = owner ?? Ids.Alice, State = state, CurrentKeyVersion = keyVersion, MaxConcurrentSessions = maxSessions,
    };

    private static MachineRecord Machine(bool revoked = false, DirectoryObjectId? id = null, bool enabled = true, bool inGroup = true) =>
        new() { ComputerId = id ?? Ids.Pc1, Revoked = revoked, AdAccountEnabled = enabled, InAuthorizedComputerGroup = inGroup };

    private static AccessRequestContext Request(ValidatedPrincipal? p = null, int keyVersion = 3, EndpointTrustResult? trust = null, Guid? session = null) => new()
    {
        Principal = p ?? Ids.Principal(), DeviceId = Ids.Device1, PresentedKeyVersion = keyVersion,
        SessionId = session ?? Guid.NewGuid(), EndpointTrust = trust ?? Ids.StrictTrust(), ServerNowUtc = Now,
    };

    private static AccessRule Allow(SubjectKind kind, DirectoryObjectId subject, AccessRights rights = AccessRights.ReadWrite,
        DeviceScopeKind scope = DeviceScopeKind.AnyRegisteredDevice, Guid? device = null, DateTimeOffset? from = null, DateTimeOffset? until = null, bool enabled = true) => new()
    {
        RuleId = Guid.NewGuid(), Effect = RuleEffect.Allow, SubjectKind = kind, SubjectId = subject, DeviceScope = scope, DeviceId = device,
        Rights = rights, ValidFromUtc = from, ValidUntilUtc = until, Enabled = enabled,
    };

    private static AccessRule Deny(SubjectKind kind, DirectoryObjectId subject, AccessRights rights = AccessRights.ReadWrite, DateTimeOffset? until = null) =>
        Allow(kind, subject, rights, until: until) with { Effect = RuleEffect.Deny };

    private static AccessDecision Eval(IEnumerable<AccessRule> rules, AccessRequestContext? req = null, DeviceRecord? device = null,
        MachineRecord? machine = null, IEnumerable<ActiveSessionInfo>? sessions = null, bool useDefaultDevice = true, bool useDefaultMachine = true) =>
        new AccessPolicyEvaluator(rules).Evaluate(req ?? Request(),
            device ?? (useDefaultDevice ? Device() : null), machine ?? (useDefaultMachine ? Machine() : null), sessions ?? []);

    [Test(Covers = "REQ-23.11 deny-by-default")]
    public static void NoRules_Denies()
    {
        var d = Eval([]);
        Assert.Equal(AccessRights.None, d.Rights);
        Assert.Equal(DecisionReason.NoMatchingAllowRule, d.Reason);
    }

    [Test(Covers = "REQ-23.2")]
    public static void UserAllow_Grants()
    {
        var d = Eval([Allow(SubjectKind.User, Ids.Alice)]);
        Assert.Equal(AccessRights.ReadWrite, d.Rights);
        Assert.Equal(DecisionReason.Granted, d.Reason);
    }

    [Test(Covers = "REQ-23.2")]
    public static void RuleForOtherUser_DoesNotGrant() =>
        Assert.Equal(AccessRights.None, Eval([Allow(SubjectKind.User, Ids.Bob)]).Rights);

    [Test(Covers = "REQ-23.3")]
    public static void GroupAllow_GrantsOnlyToMembers()
    {
        var rules = new[] { Allow(SubjectKind.Group, Ids.FinanceGroup, AccessRights.Read) };
        Assert.Equal(AccessRights.Read, Eval(rules, Request(Ids.Principal(groups: [Ids.FinanceGroup]))).Rights);
        Assert.Equal(AccessRights.None, Eval(rules, Request(Ids.Principal())).Rights);
    }

    [Test(Covers = "REQ-23.4")]
    public static void DepartmentAllow_Grants() =>
        Assert.Equal(AccessRights.ReadWrite, Eval([Allow(SubjectKind.Department, Ids.HrDept)], Request(Ids.Principal(depts: [Ids.HrDept]))).Rights);

    [Test(Covers = "REQ-23.1")]
    public static void ComputerAllow_GrantsOnlyOnThatComputer()
    {
        var rules = new[] { Allow(SubjectKind.Computer, Ids.Pc2) };
        Assert.Equal(AccessRights.None, Eval(rules).Rights);
        var onPc2 = Request(Ids.Principal(computer: Ids.Pc2));
        Assert.Equal(AccessRights.ReadWrite, Eval(rules, onPc2, machine: Machine(id: Ids.Pc2)).Rights);
    }

    [Test(Covers = "REQ-23.12 explicit deny precedence")]
    public static void ExplicitDeny_BeatsAnyNumberOfAllows()
    {
        var p = Ids.Principal(groups: [Ids.FinanceGroup], depts: [Ids.HrDept]);
        var d = Eval([
            Allow(SubjectKind.User, Ids.Alice), Allow(SubjectKind.Group, Ids.FinanceGroup), Allow(SubjectKind.Department, Ids.HrDept),
            Deny(SubjectKind.Group, Ids.FinanceGroup),
        ], Request(p));
        Assert.Equal(AccessRights.None, d.Rights);
        Assert.Equal(DecisionReason.ExplicitDeny, d.Reason);
        Assert.Equal(1, d.MatchedDenyRules.Count);
    }

    [Test(Covers = "REQ-23.7")]
    public static void DenyWrite_DowngradesToReadOnly()
    {
        var d = Eval([Allow(SubjectKind.User, Ids.Alice), Deny(SubjectKind.User, Ids.Alice, AccessRights.Write)]);
        Assert.Equal(AccessRights.Read, d.Rights);
    }

    [Test(Covers = "REQ-23.7")]
    public static void AllowReadOnly_GrantsReadOnly() =>
        Assert.Equal(AccessRights.Read, Eval([Allow(SubjectKind.User, Ids.Alice, AccessRights.Read)]).Rights);

    [Test(Covers = "REQ-23.5")]
    public static void SpecificDeviceRule_MatchesOnlyThatDevice()
    {
        Assert.Equal(AccessRights.ReadWrite, Eval([Allow(SubjectKind.User, Ids.Alice, scope: DeviceScopeKind.SpecificDevice, device: Ids.Device1)]).Rights);
        Assert.Equal(AccessRights.None, Eval([Allow(SubjectKind.User, Ids.Alice, scope: DeviceScopeKind.SpecificDevice, device: Ids.Device2)]).Rights);
    }

    [Test(Covers = "REQ-23.6 device ownership")]
    public static void OwnedByRequestingUser_MatchesOnlyOwner()
    {
        var rule = Allow(SubjectKind.Group, Ids.FinanceGroup, scope: DeviceScopeKind.OwnedByRequestingUser);
        var bob = Request(Ids.Principal(user: Ids.Bob, groups: [Ids.FinanceGroup]));
        Assert.Equal(AccessRights.None, Eval([rule], bob, Device(owner: Ids.Alice)).Rights);
        Assert.Equal(AccessRights.ReadWrite, Eval([rule], bob, Device(owner: Ids.Bob)).Rights);
    }

    [Test(Covers = "REQ-23.6: shared USB has no owner")]
    public static void OwnedByRequestingUser_DoesNotMatchSharedDevice()
    {
        var rule = Allow(SubjectKind.User, Ids.Alice, scope: DeviceScopeKind.OwnedByRequestingUser);
        Assert.Equal(AccessRights.None, Eval([rule], device: Device() with { OwnerUserId = null }).Rights);
    }

    [Test(Covers = "REQ-23.9 temporary access")]
    public static void TemporaryAccess_RespectsWindowAndCapsDecision()
    {
        var until = Now.AddMinutes(20);
        var d = Eval([Allow(SubjectKind.User, Ids.Alice, until: until)]);
        Assert.Equal(AccessRights.ReadWrite, d.Rights);
        Assert.Equal(until, d.NotAfterUtc);

        Assert.Equal(AccessRights.None, Eval([Allow(SubjectKind.User, Ids.Alice, until: Now)]).Rights, "Expired at exactly now must deny.");
        Assert.Equal(AccessRights.None, Eval([Allow(SubjectKind.User, Ids.Alice, from: Now.AddMinutes(1))]).Rights, "Not yet valid must deny.");
    }

    [Test]
    public static void DisabledRule_IsIgnored() =>
        Assert.Equal(AccessRights.None, Eval([Allow(SubjectKind.User, Ids.Alice, enabled: false)]).Rights);

    [Test]
    public static void MalformedRule_FailsClosed()
    {
        var bad = Allow(SubjectKind.User, Ids.Alice, scope: DeviceScopeKind.SpecificDevice, device: null);
        var d = Eval([Allow(SubjectKind.User, Ids.Alice), bad]);
        Assert.Equal(AccessRights.None, d.Rights);
        Assert.Equal(DecisionReason.MalformedRule, d.Reason);
    }

    [Test(Covers = "T34.02 USB revocation")]
    public static void RevokedDevice_Denied() =>
        Assert.Equal(DecisionReason.DeviceRevoked, Eval([Allow(SubjectKind.User, Ids.Alice)], device: Device(DeviceLifecycleState.Revoked)).Reason);

    [Test]
    public static void SuspendedOrUnregisteredDevice_Denied()
    {
        Assert.Equal(DecisionReason.DeviceNotActive, Eval([Allow(SubjectKind.User, Ids.Alice)], device: Device(DeviceLifecycleState.Suspended)).Reason);
        Assert.Equal(DecisionReason.DeviceNotRegistered, Eval([Allow(SubjectKind.User, Ids.Alice)], useDefaultDevice: false).Reason);
    }

    [Test(Covers = "T34.03 machine revocation")]
    public static void RevokedMachine_Denied() =>
        Assert.Equal(DecisionReason.MachineRevoked, Eval([Allow(SubjectKind.User, Ids.Alice)], machine: Machine(revoked: true)).Reason);

    [Test]
    public static void MachineRecordForDifferentComputer_Denied() =>
        Assert.Equal(DecisionReason.MachineIdentityMismatch, Eval([Allow(SubjectKind.User, Ids.Alice)], machine: Machine(id: Ids.Pc2)).Reason);

    [Test(Covers = "REQ-24 untrusted denied")]
    public static void InsufficientEndpointTrust_Denied()
    {
        var trust = new EndpointTrustResult(EndpointTrustLevel.Untrusted, false, [], null);
        Assert.Equal(DecisionReason.EndpointTrustInsufficient, Eval([Allow(SubjectKind.User, Ids.Alice)], Request(trust: trust)).Reason);
    }

    [Test(Covers = "REQ-26 key-version validation / T34.15 metadata rollback")]
    public static void OlderKeyVersion_DeniedAndFlaggedAsPossibleClone()
    {
        var d = Eval([Allow(SubjectKind.User, Ids.Alice)], Request(keyVersion: 2));
        Assert.Equal(DecisionReason.KeyVersionMismatch, d.Reason);
        Assert.True(d.SuspectedClone);
    }

    [Test(Covers = "T34.08 duplicate USB identities")]
    public static void SecondConcurrentSessionOnOtherMachine_DeniedAsSuspectedClone()
    {
        var existing = new ActiveSessionInfo(Guid.NewGuid(), Ids.Device1, Ids.Pc2);
        var d = Eval([Allow(SubjectKind.User, Ids.Alice)], sessions: [existing]);
        Assert.Equal(DecisionReason.ConcurrentSessionLimit, d.Reason);
        Assert.True(d.SuspectedClone);
    }

    [Test]
    public static void OwnSessionDoesNotCountAgainstConcurrencyLimit()
    {
        var session = Guid.NewGuid();
        var d = Eval([Allow(SubjectKind.User, Ids.Alice)], Request(session: session), sessions: [new ActiveSessionInfo(session, Ids.Device1, Ids.Pc1)]);
        Assert.Equal(AccessRights.ReadWrite, d.Rights);
    }

    [Test(Covers = "REQ-24 compatibility approval caps decision")]
    public static void CompatibilityExpiry_CapsDecision()
    {
        var until = Now.AddMinutes(5);
        var trust = new EndpointTrustResult(EndpointTrustLevel.Compatibility, true, [], until);
        Assert.Equal(until, Eval([Allow(SubjectKind.User, Ids.Alice, until: Now.AddHours(1))], Request(trust: trust)).NotAfterUtc);
    }

    [Test(Covers = "REQ-23.13 stable identifiers")]
    public static void EmptyGuidIsNotAValidIdentity() =>
        Assert.Throws<ArgumentException>(() => _ = new DirectoryObjectId(Guid.Empty));

    [Test(Covers = "Scenario D / AT-08 removed from authorized group")]
    public static void MachineNotInAuthorizedGroup_Denied() =>
        Assert.Equal(DecisionReason.MachineNotInAuthorizedGroup, Eval([Allow(SubjectKind.User, Ids.Alice)], machine: Machine(inGroup: false)).Reason);

    [Test(Covers = "Section 6 AD computer account status")]
    public static void DisabledComputerAccount_Denied() =>
        Assert.Equal(DecisionReason.MachineAccountDisabled, Eval([Allow(SubjectKind.User, Ids.Alice)], machine: Machine(enabled: false)).Reason);

    [Test(Covers = "Scenario C / AT-05 unknown machine claiming the domain")]
    public static void UnregisteredMachine_DeniedEvenWithValidUserRule() =>
        Assert.Equal(DecisionReason.MachineNotRegistered, Eval([Allow(SubjectKind.User, Ids.Alice)], useDefaultMachine: false).Reason);

    [Test(Covers = "Section 6 configurable groups")]
    public static void GroupOptions_RejectSharedGroupsAndBlankNames()
    {
        ConfiguredGroup G(string n, string id) => new(n, DirectoryObjectId.Parse(id));
        var ok = new UsbSecurityGroupOptions
        {
            AuthorizedComputers = G(UsbSecurityGroupOptions.DefaultAuthorizedComputers, "10000000-0000-0000-0000-000000000001"),
            Administrators = G(UsbSecurityGroupOptions.DefaultAdministrators, "10000000-0000-0000-0000-000000000002"),
            RecoveryAdministrators = G(UsbSecurityGroupOptions.DefaultRecoveryAdministrators, "10000000-0000-0000-0000-000000000003"),
            Auditors = G(UsbSecurityGroupOptions.DefaultAuditors, "10000000-0000-0000-0000-000000000004"),
        };
        ok.Validate();
        Assert.Throws<InvalidOperationException>(() => (ok with { RecoveryAdministrators = ok.Administrators }).Validate());
        Assert.Throws<InvalidOperationException>(() => (ok with { Auditors = G(" ", "10000000-0000-0000-0000-000000000009") }).Validate());
    }
}
