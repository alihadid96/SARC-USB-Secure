using System.Security.Cryptography;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Sessions;
using SARC.USB.Security.Core.Time;
using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.Core.Tests;

internal sealed class FakeMonotonicClock : IMonotonicClock
{
    public TimeSpan Now { get; private set; } = TimeSpan.FromHours(1);
    public void Advance(TimeSpan by) { if (by < TimeSpan.Zero) throw new ArgumentException("Monotonic clocks cannot go backwards."); Now += by; }
}

internal enum FlushBehavior { Complete, Hang, Throw }

internal sealed class FakeSink : ISessionTerminationSink
{
    public FlushBehavior Flush { get; set; } = FlushBehavior.Complete;
    public bool ForceResult { get; set; } = true;
    public List<string> Calls { get; } = [];
    public bool Blocked { get; private set; }

    public void BlockNewAccess(TerminationReason reason) { Blocked = true; lock (Calls) Calls.Add($"Block:{reason}"); }

    public async Task FlushAndDismountAsync(CancellationToken cancellationToken)
    {
        lock (Calls) Calls.Add("Flush");
        switch (Flush)
        {
            case FlushBehavior.Throw: throw new IOException("disk full");
            case FlushBehavior.Hang: await Task.Delay(Timeout.Infinite, cancellationToken); break;
        }
    }

    public bool ForceDismount() { lock (Calls) Calls.Add("Force"); return ForceResult; }
    public void ZeroizeKeys() { lock (Calls) Calls.Add("Zeroize"); }
}

/// <summary>A complete server + client lease setup for tests.</summary>
internal sealed class LeaseFixture : IDisposable
{
    public FakeMonotonicClock Clock { get; } = new();
    public DateTimeOffset ServerNow { get; set; } = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
    public SessionOptions Options { get; } = new();
    public Guid SessionId { get; } = Guid.NewGuid();
    public ValidatedPrincipal Principal { get; } = Ids.Principal();
    public Guid DeviceId { get; } = Ids.Device1;
    public EcdsaLeaseSigner Signer { get; }
    public PinnedEcdsaVerifier Verifier { get; } = new();
    public InMemoryReplayGuard Replay { get; } = new(TimeSpan.FromMinutes(10));
    public LeaseIssuer Issuer { get; }
    public LeaseClient Client { get; }

    public LeaseFixture()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Verifier.AddTrustedKey("srv-2026-01", key.ExportSubjectPublicKeyInfo());
        Signer = new EcdsaLeaseSigner("srv-2026-01", key);
        Issuer = new LeaseIssuer(Signer, Replay, Options.LeaseDuration);
        Client = new LeaseClient(SessionId, DeviceId, Principal.ComputerId.Value, Verifier, Clock, Options);
    }

    public static AccessDecision Grant(AccessRights rights, DateTimeOffset? notAfter = null) => new()
    {
        Rights = rights,
        Reason = rights == AccessRights.None ? DecisionReason.NoMatchingAllowRule : DecisionReason.Granted,
        MatchedAllowRules = [],
        MatchedDenyRules = [],
        NotAfterUtc = notAfter,
    };

    /// <summary>Runs one full heartbeat: client request → server issue → client validate.</summary>
    public (LeaseValidationStatus Status, ActiveLease? Lease, LeaseIssueResult Issue) Heartbeat(AccessDecision decision, int keyVersion = 3)
    {
        var req = Client.CreateRequest(keyVersion);
        var issue = Issuer.Issue(req, Principal, decision, ServerNow);
        if (issue.Lease is null) return (LeaseValidationStatus.NoPendingRequest, null, issue);
        var status = Client.TryAccept(issue.Lease, out var active);
        return (status, active, issue);
    }

    public void Dispose() { Signer.Dispose(); Verifier.Dispose(); }
}

internal static class Ids
{
    public static readonly DirectoryObjectId Alice = DirectoryObjectId.Parse("11111111-1111-1111-1111-111111111111");
    public static readonly DirectoryObjectId Bob = DirectoryObjectId.Parse("22222222-2222-2222-2222-222222222222");
    public static readonly DirectoryObjectId Pc1 = DirectoryObjectId.Parse("aaaaaaaa-0000-0000-0000-000000000001");
    public static readonly DirectoryObjectId Pc2 = DirectoryObjectId.Parse("aaaaaaaa-0000-0000-0000-000000000002");
    public static readonly DirectoryObjectId FinanceGroup = DirectoryObjectId.Parse("99999999-0000-0000-0000-000000000001");
    public static readonly DirectoryObjectId HrDept = DirectoryObjectId.Parse("88888888-0000-0000-0000-000000000001");
    public static readonly Guid Device1 = Guid.Parse("dddddddd-0000-0000-0000-000000000001");
    public static readonly Guid Device2 = Guid.Parse("dddddddd-0000-0000-0000-000000000002");
    public const string Thumb = "AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12";

    public static ValidatedPrincipal Principal(DirectoryObjectId? user = null, DirectoryObjectId? computer = null,
        DirectoryObjectId[]? groups = null, DirectoryObjectId[]? depts = null) =>
        ValidatedPrincipal.FromServerValidation(user ?? Alice, computer ?? Pc1, groups ?? [], depts ?? [],
            IdentityValidationSource.ServerSideKerberos, Thumb);

    public static EndpointTrustResult StrictTrust() => new(EndpointTrustLevel.Strict, true, [], null);
}
