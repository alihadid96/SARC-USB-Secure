using System.Security.Cryptography;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Sessions;

namespace SARC.USB.Security.Core.Tests;

public static class LeaseTests
{
    [Test(Covers = "REQ-22.2 short-lived lease")]
    public static void HappyPath_LeaseExpiresAfterConfiguredDurationOnMonotonicClock()
    {
        using var f = new LeaseFixture();
        var (status, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        Assert.Equal(LeaseValidationStatus.Accepted, status);
        Assert.Equal(f.Clock.Now + TimeSpan.FromSeconds(60), Assert.NotNull(lease).ExpiresAtMonotonic);
    }

    [Test(Covers = "REQ-22 defaults")]
    public static void DefaultTimings_Are30sHeartbeatAnd60sLease()
    {
        var o = new SessionOptions();
        Assert.Equal(TimeSpan.FromSeconds(30), o.HeartbeatInterval);
        Assert.Equal(TimeSpan.FromSeconds(60), o.LeaseDuration);
        o.Validate();
    }

    [Test]
    public static void UnsafeTimingConfigurations_AreRejected()
    {
        Assert.Throws<InvalidOperationException>(() => new SessionOptions { LeaseDuration = TimeSpan.FromSeconds(45) }.Validate());
        Assert.Throws<InvalidOperationException>(() => new SessionOptions { LeaseDuration = TimeSpan.FromHours(1), HeartbeatInterval = TimeSpan.FromMinutes(10) }.Validate());
        Assert.Throws<InvalidOperationException>(() => new SessionOptions { FlushDeadline = TimeSpan.FromMinutes(5) }.Validate());
    }

    [Test(Covers = "T34.07 local clock manipulation")]
    public static void LeaseLifetimeIgnoresWallClock()
    {
        // The client never reads the wall clock for expiry. Even a server-side IssuedAtUtc far in
        // the past or future (as a skewed client would perceive it) does not change local expiry.
        using var f = new LeaseFixture();
        f.ServerNow = DateTimeOffset.UnixEpoch;
        var (status, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        Assert.Equal(LeaseValidationStatus.Accepted, status);
        Assert.Equal(f.Clock.Now + f.Options.LeaseDuration, lease!.ExpiresAtMonotonic);
    }

    [Test(Covers = "REQ-22 network delay cannot lengthen lease")]
    public static void ValidityCountsFromRequestSendTime()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var sentAt = f.Clock.Now;
        var issued = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        f.Clock.Advance(TimeSpan.FromSeconds(20)); // slow network
        Assert.Equal(LeaseValidationStatus.Accepted, f.Client.TryAccept(issued, out var lease));
        Assert.Equal(sentAt + TimeSpan.FromSeconds(60), lease!.ExpiresAtMonotonic);
    }

    [Test(Covers = "REQ-22 no silent extension")]
    public static void ResponseArrivingAfterValidity_IsRejected()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var issued = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        f.Clock.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(LeaseValidationStatus.AlreadyExpired, f.Client.TryAccept(issued, out _));
    }

    [Test(Covers = "T34.06 replayed authorization requests")]
    public static void ReplayedRequest_IsRejectedByServer()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        Assert.Equal(LeaseIssueStatus.Issued, f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Status);
        var replay = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow);
        Assert.Equal(LeaseIssueStatus.Replay, replay.Status);
    }

    [Test(Covers = "T34.06 replayed authorization requests")]
    public static void RequestWithOldSequenceButNewNonce_IsRejected()
    {
        using var f = new LeaseFixture();
        var r1 = f.Client.CreateRequest(3);
        var r2 = f.Client.CreateRequest(3);
        Assert.Equal(ReplayCheckResult.Accepted, f.Replay.CheckAndRecord(r2, f.ServerNow));
        var forged = r1 with { ClientNonce = RandomNumberGenerator.GetBytes(32) };
        Assert.Equal(ReplayCheckResult.SequenceNotIncreasing, f.Replay.CheckAndRecord(forged, f.ServerNow));
    }

    [Test(Covers = "REQ-22.13 token replay")]
    public static void ReplayedLeaseResponse_IsRejectedByClient()
    {
        using var f = new LeaseFixture();
        var (_, _, issue) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        f.Client.CreateRequest(3); // next heartbeat outstanding
        Assert.Equal(LeaseValidationStatus.NonceMismatch, f.Client.TryAccept(issue.Lease!, out _));
    }

    [Test(Covers = "REQ-22.14 no reusable tokens")]
    public static void AcceptedResponse_IsSingleUse()
    {
        using var f = new LeaseFixture();
        var (status, _, issue) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite));
        Assert.Equal(LeaseValidationStatus.Accepted, status);
        Assert.Equal(LeaseValidationStatus.NoPendingRequest, f.Client.TryAccept(issue.Lease!, out _));
    }

    [Test]
    public static void ResponseToSupersededRequest_IsRejected()
    {
        using var f = new LeaseFixture();
        var r1 = f.Client.CreateRequest(3);
        var lease1 = f.Issuer.Issue(r1, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        f.Client.CreateRequest(3);
        Assert.Equal(LeaseValidationStatus.NonceMismatch, f.Client.TryAccept(lease1, out _));
    }

    [Test]
    public static void TamperedLease_FailsSignature()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var signed = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.Read), f.ServerNow).Lease!;
        var tampered = signed with { Lease = signed.Lease with { Rights = AccessRights.ReadWrite } };
        Assert.Equal(LeaseValidationStatus.BadSignature, f.Client.TryAccept(tampered, out _));
        var longer = signed with { Lease = signed.Lease with { Validity = TimeSpan.FromSeconds(59) } };
        Assert.Equal(LeaseValidationStatus.BadSignature, f.Client.TryAccept(longer, out _));
    }

    [Test]
    public static void LeaseFromUntrustedKey_FailsSignature()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        using var rogue = new EcdsaLeaseSigner("srv-2026-01", ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var rogueIssuer = new LeaseIssuer(rogue, new InMemoryReplayGuard(TimeSpan.FromMinutes(10)), f.Options.LeaseDuration);
        var forged = rogueIssuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        Assert.Equal(LeaseValidationStatus.BadSignature, f.Client.TryAccept(forged, out _));
    }

    [Test]
    public static void LeaseForAnotherComputer_IsRejected()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var other = Ids.Principal(computer: Ids.Pc2);
        var signed = f.Issuer.Issue(req, other, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        Assert.Equal(LeaseValidationStatus.WrongComputer, f.Client.TryAccept(signed, out _));
    }

    [Test]
    public static void ServerRefusesWhenDecisionDenies()
    {
        using var f = new LeaseFixture();
        var (_, lease, issue) = f.Heartbeat(LeaseFixture.Grant(AccessRights.None));
        Assert.Equal(LeaseIssueStatus.NotAuthorized, issue.Status);
        Assert.Null(lease);
    }

    [Test(Covers = "REQ-23.9 temporary access caps lease")]
    public static void LeaseIsCappedByTemporaryAccessWindow()
    {
        using var f = new LeaseFixture();
        var (status, lease, _) = f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite, f.ServerNow.AddSeconds(15)));
        Assert.Equal(LeaseValidationStatus.Accepted, status);
        Assert.Equal(TimeSpan.FromSeconds(15), lease!.Lease.Validity);
    }

    [Test]
    public static void SequentialHeartbeats_AllAccepted()
    {
        using var f = new LeaseFixture();
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(LeaseValidationStatus.Accepted, f.Heartbeat(LeaseFixture.Grant(AccessRights.ReadWrite)).Status);
            f.Clock.Advance(TimeSpan.FromSeconds(30));
        }
    }

    [Test]
    public static void AllZeroNonce_IsRejected()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3) with { ClientNonce = new byte[32] };
        Assert.Equal(ReplayCheckResult.InvalidNonce, f.Replay.CheckAndRecord(req, f.ServerNow));
    }
}
