using System.Security.Cryptography.X509Certificates;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Security.API.Tests;

/// <summary>Real HTTPS with mutual TLS against the real Security API host, test PKI, real SQLite file.</summary>
public static class LeaseApiTests
{
    [Test(Covers = "Scenario A / AT-01: authorized workstation gets a lease the client can verify")]
    public static async Task AuthorizedWorkstation_GetsVerifiableLease()
    {
        await using var f = await ApiFixture.StartAsync();
        using var http = f.Client(f.Machine1);
        var lc = f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1);
        var (status, body) = await ApiFixture.PostLease(http, lc.CreateRequest(1));
        Assert.Equal(200, status, $"Expected 200 but got {status} ({body.Reason}).");
        Assert.True(body.Granted);
        Assert.Equal(LeaseValidationStatus.Accepted, lc.TryAccept(body.Lease!.ToSignedLease(), out var active));
        Assert.Equal(TimeSpan.FromSeconds(60), active!.Lease.Validity);

        // Heartbeat: second lease on the same session also accepted, with a higher sequence.
        var (status2, body2) = await ApiFixture.PostLease(http, lc.CreateRequest(1));
        Assert.Equal(200, status2);
        Assert.Equal(LeaseValidationStatus.Accepted, lc.TryAccept(body2.Lease!.ToSignedLease(), out _));
    }

    [Test(Covers = "T34.06 / THREAT 14: replayed request refused over HTTPS")]
    public static async Task ReplayedRequest_Is409()
    {
        await using var f = await ApiFixture.StartAsync();
        using var http = f.Client(f.Machine1);
        var req = f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1);
        Assert.Equal(200, (await ApiFixture.PostLease(http, req)).Status);
        var (status, body) = await ApiFixture.PostLease(http, req);
        Assert.Equal(409, status);
        Assert.Equal("Replay", body.Reason);
    }

    [Test(Covers = "Scenario B / AT-02, AT-03: certificate from another CA cannot even connect")]
    public static async Task CertificateFromOtherCa_FailsTlsHandshake()
    {
        await using var f = await ApiFixture.StartAsync();
        using var rogue = new TestPki("Rogue");
        using var http = f.Client(rogue.IssueMachineCertificate("pc1.sarc.local"));
        await ExpectConnectionRefused(http, f);
    }

    [Test(Covers = "AT-06: no machine certificate cannot connect")]
    public static async Task NoClientCertificate_FailsTlsHandshake()
    {
        await using var f = await ApiFixture.StartAsync();
        using var http = f.Client(null);
        await ExpectConnectionRefused(http, f);
    }

    [Test(Covers = "Scenario G: expired machine certificate refused with a clear reason")]
    public static async Task ExpiredCertificate_Is403CertificateExpired()
    {
        await using var f = await ApiFixture.StartAsync();
        using var expired = f.Pki.IssueMachineCertificate("pc1.sarc.local", notBefore: DateTimeOffset.UtcNow.AddDays(-30), notAfter: DateTimeOffset.UtcNow.AddDays(-1));
        using var http = f.Client(expired);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("CertificateExpired", body.Reason);
    }

    [Test(Covers = "Scenario C / AT-05: valid SARC certificate but computer not registered")]
    public static async Task UnregisteredComputer_Is403()
    {
        await using var f = await ApiFixture.StartAsync();
        using var http = f.Client(f.Machine2); // issued by the SARC CA, never registered
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc2).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("ComputerNotRegistered", body.Reason);
    }

    [Test(Covers = "Scenario D / AT-08: computer removed from the authorized AD group")]
    public static async Task RemovedFromGroup_Is403()
    {
        await using var f = await ApiFixture.StartAsync();
        f.Directory.InGroup = false;
        using var http = f.Client(f.Machine1);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("MachineNotInAuthorizedGroup", body.Reason);
    }

    [Test(Covers = "Scenario E / AT-09: revoked USB")]
    public static async Task RevokedUsb_Is403()
    {
        await using var f = await ApiFixture.StartAsync((db, _) =>
            db.Execute("UPDATE USBDevices SET Status = 'Revoked', RevokedUtc = '2026-12-20T00:00:00.000Z';"));
        using var http = f.Client(f.Machine1);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("DeviceRevoked", body.Reason);
    }

    [Test(Covers = "Scenario F / section 11: AD unreachable means no access")]
    public static async Task DirectoryUnavailable_Is503()
    {
        await using var f = await ApiFixture.StartAsync();
        f.Directory.Reachable = false;
        using var http = f.Client(f.Machine1);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        Assert.Equal(503, status);
        Assert.Equal("DirectoryUnavailable", body.Reason);
    }

    [Test(Covers = "REQ-24: no TPM attestation ⇒ not STRICT ⇒ refused")]
    public static async Task CertificateWithoutTpmAttestation_Is403()
    {
        X509Certificate2? noTpm = null;
        await using var f = await ApiFixture.StartAsync((db, fx) =>
        {
            noTpm = fx.Pki.IssueMachineCertificate("pc2.sarc.local", tpmPolicy: false);
            fx.RegisterComputer(db, 2, ApiFixture.Pc2, noTpm, tpm: false);
        });
        using var http = f.Client(noTpm);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc2).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("EndpointTrustInsufficient", body.Reason);
        noTpm!.Dispose();
    }

    [Test(Covers = "REQ-24 / CertificateConfiguration §3: weak 'user credentials' attestation is not STRICT")]
    public static async Task WeakAttestationPolicy_Is403()
    {
        X509Certificate2? weak = null;
        await using var f = await ApiFixture.StartAsync((db, fx) =>
        {
            weak = fx.Pki.IssueMachineCertificate("pc2.sarc.local", policyOid: "1.3.6.1.4.1.311.21.32");
            fx.RegisterComputer(db, 2, ApiFixture.Pc2, weak, tpm: true);
        });
        using var http = f.Client(weak);
        var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc2).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("EndpointTrustInsufficient", body.Reason);
        weak!.Dispose();
    }

    [Test(Covers = "Session cannot be continued from another machine")]
    public static async Task SessionIdFromOtherComputer_IsRefused()
    {
        await using var f = await ApiFixture.StartAsync((db, fx) => fx.RegisterComputer(db, 2, ApiFixture.Pc2, fx.Machine2));
        var session = Guid.NewGuid();
        using (var http1 = f.Client(f.Machine1))
        {
            Assert.Equal(200, (await ApiFixture.PostLease(http1, f.NewLeaseClient(session, ApiFixture.Pc1).CreateRequest(1))).Status);
        }
        // Raise the device limit so the concurrency rule does not fire first; the session check must still refuse.
        using (var db = f.OpenDb()) { db.Execute("UPDATE USBDevices SET MaxConcurrentSessions = 5;"); }
        using var http2 = f.Client(f.Machine2);
        var lc2 = f.NewLeaseClient(session, ApiFixture.Pc2);
        lc2.CreateRequest(1); // burn sequence 1 so the next request carries sequence 2
        var (status, body) = await ApiFixture.PostLease(http2, lc2.CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("SessionConflict", body.Reason);
    }

    [Test(Covers = "T34.08: same USB on a second computer at the same time")]
    public static async Task SameUsbOnSecondComputer_IsRefusedAsPossibleClone()
    {
        await using var f = await ApiFixture.StartAsync((db, fx) => fx.RegisterComputer(db, 2, ApiFixture.Pc2, fx.Machine2));
        using (var http1 = f.Client(f.Machine1))
        {
            Assert.Equal(200, (await ApiFixture.PostLease(http1, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1))).Status);
        }
        using var http2 = f.Client(f.Machine2);
        var (status, body) = await ApiFixture.PostLease(http2, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc2).CreateRequest(1));
        Assert.Equal(403, status);
        Assert.Equal("ConcurrentSessionLimit", body.Reason);
    }

    [Test(Covers = "Section 15: every decision is logged, allow and deny")]
    public static async Task Decisions_AreWrittenToAccessLog()
    {
        await using var f = await ApiFixture.StartAsync();
        using var http = f.Client(f.Machine1);
        await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        f.Directory.InGroup = false;
        await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
        using var db = f.OpenDb();
        using var q = db.Prepare("SELECT Decision, FailureReason, AdComputerObjectId FROM AccessLogs ORDER BY AccessLogId;");
        Assert.True(q.Step()); Assert.Equal("Allow", q.GetString(0)); Assert.Equal(ApiFixture.Pc1.ToString(), q.GetString(2));
        Assert.True(q.Step()); Assert.Equal("Deny", q.GetString(0)); Assert.Equal("MachineNotInAuthorizedGroup", q.GetString(1));
    }

    [Test(Covers = "Configuration: production cannot switch off revocation checking")]
    public static void NoCheckRevocation_IsRefusedWithoutTestFlag()
    {
        var s = new ApiSettings { TrustedCaCertificateFiles = ["ca.cer"], RevocationMode = "NoCheck" };
        Assert.Throws<InvalidOperationException>(s.Validate);
        Assert.Equal("Online", new ApiSettings().RevocationMode);
        Assert.Throws<InvalidOperationException>(new ApiSettings { TrustedCaCertificateFiles = [] }.Validate);
    }

    private static async Task ExpectConnectionRefused(HttpClient http, ApiFixture f)
    {
        try
        {
            var (status, body) = await ApiFixture.PostLease(http, f.NewLeaseClient(Guid.NewGuid(), ApiFixture.Pc1).CreateRequest(1));
            throw new AssertionException($"Connection should have been refused, got HTTP {status} {body?.Reason}.");
        }
        catch (HttpRequestException) { /* handshake or connection rejected: expected */ }
    }
}
