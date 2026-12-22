using System.Text.Json;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Leases;

namespace SARC.USB.Security.Core.Tests;

public static class LeaseWireTests
{
    [Test(Covers = "Lease survives JSON transport and still verifies")]
    public static void SignedLease_RoundTripsThroughJson_AndVerifies()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var wireReq = JsonSerializer.Deserialize<LeaseRequestWire>(JsonSerializer.Serialize(LeaseRequestWire.From(req)))!.ToRequest()!;
        var issued = f.Issuer.Issue(wireReq, f.Principal, LeaseFixture.Grant(AccessRights.ReadWrite), f.ServerNow).Lease!;
        var json = JsonSerializer.Serialize(SignedLeaseWire.From(issued));
        var back = JsonSerializer.Deserialize<SignedLeaseWire>(json)!.ToSignedLease();
        Assert.Equal(LeaseValidationStatus.Accepted, f.Client.TryAccept(back, out _));
    }

    [Test]
    public static void TamperedWireLease_FailsSignature()
    {
        using var f = new LeaseFixture();
        var req = f.Client.CreateRequest(3);
        var issued = f.Issuer.Issue(req, f.Principal, LeaseFixture.Grant(AccessRights.Read), f.ServerNow).Lease!;
        var tampered = SignedLeaseWire.From(issued) with { Rights = (int)AccessRights.ReadWrite };
        Assert.Equal(LeaseValidationStatus.BadSignature, f.Client.TryAccept(tampered.ToSignedLease(), out _));
    }

    [Test]
    public static void BadNonceInRequest_IsRejected()
    {
        Assert.Null(new LeaseRequestWire(Guid.NewGuid(), Guid.NewGuid(), 1, "not base64!", 1).ToRequest());
        Assert.Null(new LeaseRequestWire(Guid.NewGuid(), Guid.NewGuid(), 1, Convert.ToBase64String(new byte[5]), 1).ToRequest());
    }
}
