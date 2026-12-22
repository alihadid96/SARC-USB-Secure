using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Security;
using SARC.USB.Security.Core.Sessions;

namespace SARC.USB.Security.Core.Tests;

public static class SessionTests
{
    private static (LeaseFixture F, FakeSink Sink, SessionController S) Live(SessionOptions? options = null, AccessRights rights = AccessRights.ReadWrite)
    {
        var f = new LeaseFixture();
        var sink = new FakeSink();
        var s = new SessionController(f.SessionId, options ?? f.Options, f.Clock, sink);
        var (status, lease, _) = f.Heartbeat(LeaseFixture.Grant(rights));
        Assert.Equal(LeaseValidationStatus.Accepted, status);
        s.Activate(lease!);
        return (f, sink, s);
    }

    [Test(Covers = "T34.05 expired authorization lease")]
    public static async Task ExpiredLease_BlocksAccessImmediately_ThenShutsDownInOrder()
    {
        var (f, sink, s) = Live();
        using var _ = f;
        Assert.True(s.IsAccessAllowed(AccessRights.Write));
        f.Clock.Advance(TimeSpan.FromSeconds(60));
        Assert.False(s.IsAccessAllowed(AccessRights.Read), "Access must be refused the instant the lease expires.");
        Assert.True(sink.Blocked, "BlockNewAccess must have run before IsAccessAllowed returned.");
        await s.PollAsync();
        Assert.Equal(SessionState.Terminated, s.State);
        Assert.Equal("Block:LeaseExpired,Flush,Zeroize", string.Join(",", sink.Calls));
        Assert.Equal(ShutdownOutcome.Clean, s.LastTermination!.Outcome);
    }

    [Test(Covers = "T34.01 network disconnection during session")]
    public static async Task NetworkLoss_DoesNotExtendLease()
    {
        var (f, sink, s) = Live();
        using var _ = f;
        s.OnNetworkAvailabilityChanged(false);
        f.Clock.Advance(TimeSpan.FromSeconds(59));
        Assert.True(s.IsAccessAllowed(AccessRights.Read), "Still within the lease.");
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await s.PollAsync();
        Assert.Equal(SessionState.Terminated, s.State);
        Assert.Equal(TerminationReason.LeaseExpired, s.LastTermination!.Reason);
    }

    [Test(Covers = "REQ-22.3 periodic reauthorization")]
    public static void Renewal_KeepsSessionAlivePastFirstLease()
    {
        var (f, _, s) = Live();
        using var __ = f;
        for (int i = 0; i < 4; i++)
        {
            f.Clock.Advance(TimeSpan.FromSeconds(30));
            Assert.Equal(f.Clock.Now, s.NextHeartbeatDue);
            var (st, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
            Assert.Equal(LeaseValidationStatus.Accepted, st);
            Assert.True(s.Renew(lease!));
        }
        Assert.True(s.IsAccessAllowed(AccessRights.ReadWrite), "Two minutes in, renewed every 30 s.");
    }

    [Test(Covers = "REQ-22.16 no silent extension of expired authorization")]
    public static async Task RenewalArrivingAfterExpiry_DoesNotReviveSession()
    {
        var (f, _, s) = Live();
        using var __ = f;
        f.Clock.Advance(TimeSpan.FromSeconds(55));
        var req = f.Client.CreateRequest(3);
        var signed = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        Assert.Equal(LeaseValidationStatus.Accepted, f.Client.TryAccept(signed, out var fresh));
        f.Clock.Advance(TimeSpan.FromSeconds(6)); // old lease now expired; fresh lease still has time
        Assert.False(s.Renew(fresh!));
        await s.PollAsync();
        Assert.Equal(SessionState.Terminated, s.State);
    }

    [Test(Covers = "T34.04 user permission revocation during session")]
    public static void RenewalWithReducedRights_TakesEffectImmediately()
    {
        var (f, _, s) = Live();
        using var __ = f;
        var (_, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.Read));
        Assert.True(s.Renew(lease!));
        Assert.True(s.IsAccessAllowed(AccessRights.Read));
        Assert.False(s.IsAccessAllowed(AccessRights.Write));
    }

    [Test(Covers = "T34.02 / T34.03 / T34.04 revocation during session")]
    public static async Task ServerDenial_Terminates()
    {
        foreach (var reason in new[] { TerminationReason.DeviceRevoked, TerminationReason.MachineRevoked, TerminationReason.PermissionRevoked })
        {
            var (f, sink, s) = Live();
            using var __ = f;
            await s.OnServerDeniedAsync(reason);
            Assert.Equal(SessionState.Terminated, s.State);
            Assert.Equal(reason, s.LastTermination!.Reason);
            Assert.False(s.IsAccessAllowed(AccessRights.Read));
            Assert.True(sink.Calls.Contains("Zeroize"));
        }
    }

    [Test(Covers = "T34.11 user logoff")]
    public static async Task Logoff_Terminates()
    {
        var (f, _, s) = Live();
        using var __ = f;
        await s.OnUserLogoffAsync();
        Assert.Equal(TerminationReason.UserLogoff, s.LastTermination!.Reason);
    }

    [Test(Covers = "T34.11 workstation lock (default)")]
    public static async Task Lock_DefaultTerminates()
    {
        var (f, _, s) = Live();
        using var __ = f;
        await s.OnWorkstationLockAsync();
        Assert.Equal(SessionState.Terminated, s.State);
        Assert.Equal(TerminationReason.WorkstationLocked, s.LastTermination!.Reason);
    }

    [Test(Covers = "REQ-22.8 configurable lock behaviour")]
    public static async Task Lock_BlockMode_RefusesAccessUntilUnlock()
    {
        var (f, _, s) = Live(new SessionOptions { LockBehavior = WorkstationLockBehavior.BlockAccessWhileLocked });
        using var __ = f;
        await s.OnWorkstationLockAsync();
        Assert.Equal(SessionState.LockedBlocked, s.State);
        Assert.False(s.IsAccessAllowed(AccessRights.Read));
        s.OnWorkstationUnlock();
        Assert.True(s.IsAccessAllowed(AccessRights.Read));
    }

    [Test(Covers = "REQ-22.8 lock + expiry")]
    public static async Task Lock_BlockMode_UnlockAfterExpiryTerminates()
    {
        var (f, _, s) = Live(new SessionOptions { LockBehavior = WorkstationLockBehavior.BlockAccessWhileLocked });
        using var __ = f;
        await s.OnWorkstationLockAsync();
        f.Clock.Advance(TimeSpan.FromMinutes(2));
        s.OnWorkstationUnlock();
        await s.PollAsync();
        Assert.Equal(SessionState.Terminated, s.State);
    }

    [Test(Covers = "T34.12 sleep and hibernation")]
    public static async Task Suspend_TerminatesAndZeroizes_ResumeCannotRevive()
    {
        var (f, sink, s) = Live();
        using var __ = f;
        await s.OnSuspendAsync();
        Assert.Equal(TerminationReason.SystemSuspend, s.LastTermination!.Reason);
        Assert.True(sink.Calls.Contains("Zeroize"));
        await s.OnResumeAsync();
        Assert.Equal(SessionState.Terminated, s.State);
        var (_, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        Assert.False(s.Renew(lease!), "A terminated session cannot be renewed.");
    }

    [Test(Covers = "T34.10 Windows Service termination (graceful stop)")]
    public static async Task ServiceStopping_Terminates()
    {
        var (f, _, s) = Live();
        using var __ = f;
        await s.OnServiceStoppingAsync();
        Assert.Equal(TerminationReason.ServiceStopping, s.LastTermination!.Reason);
    }

    [Test(Covers = "REQ-22.18 bounded shutdown")]
    public static async Task HungFlush_IsForcedAfterDeadline()
    {
        var (f, sink, s) = Live(new SessionOptions { FlushDeadline = TimeSpan.FromSeconds(1) });
        using var __ = f;
        sink.Flush = FlushBehavior.Hang;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await s.TerminateAsync(TerminationReason.UserRequested);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"Shutdown took {sw.Elapsed}.");
        Assert.Equal(ShutdownOutcome.Forced, s.LastTermination!.Outcome);
        Assert.Equal("Block:UserRequested,Flush,Force,Zeroize", string.Join(",", sink.Calls));
    }

    [Test(Covers = "T34.16 full disk (logic only: failing flush)")]
    public static async Task FailingFlush_ForcesAndStillZeroizes()
    {
        var (f, sink, s) = Live();
        using var __ = f;
        sink.Flush = FlushBehavior.Throw;
        sink.ForceResult = false;
        await s.TerminateAsync(TerminationReason.UserRequested);
        Assert.Equal(ShutdownOutcome.ForcedDismountFailed, s.LastTermination!.Outcome);
        Assert.Equal("Zeroize", sink.Calls[^1]);
    }

    [Test]
    public static async Task ConcurrentTerminations_RunShutdownOnce()
    {
        var (f, sink, s) = Live();
        using var __ = f;
        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => s.TerminateAsync(TerminationReason.UserRequested))));
        Assert.Equal(1, sink.Calls.Count(c => c == "Zeroize"));
        Assert.Equal(1, sink.Calls.Count(c => c.StartsWith("Block", StringComparison.Ordinal)));
    }

    [Test]
    public static void ActivateWithExpiredLease_Throws()
    {
        using var f = new LeaseFixture();
        var (_, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        f.Clock.Advance(TimeSpan.FromSeconds(61));
        var s = new SessionController(f.SessionId, f.Options, f.Clock, new FakeSink());
        Assert.Throws<InvalidOperationException>(() => s.Activate(lease!));
    }

    [Test(Covers = "REQ-22.15 no persistent plaintext key caching")]
    public static void SensitiveBuffer_ZeroesOnDisposeAndSource()
    {
        var src = new byte[] { 1, 2, 3, 4 };
        var buf = SensitiveBuffer.TakeOwnership(src);
        Assert.True(src.All(b => b == 0), "Source copy must be wiped.");
        Assert.Equal((byte)3, buf.Span[2]);
        buf.Dispose();
        Assert.True(buf.IsAllZero());
        Assert.Throws<ObjectDisposedException>(() => _ = buf.Span.Length);
    }

    [Test(Covers = "Scenario F / AT-10 server unavailable")]
    public static void NoLeaseEverReceived_NoAccess()
    {
        using var f = new LeaseFixture();
        var s = new SessionController(f.SessionId, f.Options, f.Clock, new FakeSink());
        f.Client.CreateRequest(3); // request sent, server never answers
        f.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(SessionState.Pending, s.State);
        Assert.False(s.IsAccessAllowed(AccessRights.Read));
        Assert.Equal(AccessRights.None, s.CurrentRights);
    }
}
