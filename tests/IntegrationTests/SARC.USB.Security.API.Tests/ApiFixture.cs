using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SARC.USB.Data;
using SARC.USB.Data.Sqlite;
using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Sessions;
using SARC.USB.Security.Core.Time;

namespace SARC.USB.Security.API.Tests;

internal sealed class TestDirectory : IDirectoryService
{
    public bool Reachable { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public bool InGroup { get; set; } = true;
    public DirectoryComputer? GetComputer(DirectoryObjectId computerObjectId) =>
        Reachable ? new DirectoryComputer(true, Enabled, InGroup, true) : null;
}

/// <summary>Test-only identity (production uses Kerberos). Lives in the test project, never in src/.</summary>
internal sealed class TestUsers(DirectoryObjectId user) : IUserIdentityProvider
{
    public UserIdentity? Resolve(HttpContext context) => new(user, [], []);
}

/// <summary>Starts the real Security API on a random loopback port with a test PKI and a seeded SQLite file.</summary>
internal sealed class ApiFixture : IAsyncDisposable
{
    public static readonly DirectoryObjectId Alice = DirectoryObjectId.Parse("11111111-1111-1111-1111-111111111111");
    public static readonly DirectoryObjectId Pc1 = DirectoryObjectId.Parse("aaaaaaaa-0000-0000-0000-000000000001");
    public static readonly DirectoryObjectId Pc2 = DirectoryObjectId.Parse("aaaaaaaa-0000-0000-0000-000000000002");
    public static readonly Guid Device = Guid.Parse("dddddddd-0000-0000-0000-000000000001");

    public TestPki Pki { get; } = new("SARC Test");
    public X509Certificate2 ServerCert { get; } = TestPki.CreateServerCertificate();
    public X509Certificate2 Machine1 { get; }
    public X509Certificate2 Machine2 { get; }
    public TestDirectory Directory { get; } = new();
    public string DbPath { get; } = Path.Combine(Path.GetTempPath(), $"sarcapi-{Guid.NewGuid():N}.db");
    public PinnedEcdsaVerifier Verifier { get; } = new();
    public Uri BaseUri { get; private set; } = null!;
    private WebApplication _app = null!;
    private readonly EcdsaLeaseSigner _signer;

    public ApiFixture()
    {
        Machine1 = Pki.IssueMachineCertificate("pc1.sarc.local");
        Machine2 = Pki.IssueMachineCertificate("pc2.sarc.local");
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Verifier.AddTrustedKey("test-signing", key.ExportSubjectPublicKeyInfo());
        _signer = new EcdsaLeaseSigner("test-signing", key);
    }

    public static async Task<ApiFixture> StartAsync(Action<SqliteConnection, ApiFixture>? seed = null)
    {
        var f = new ApiFixture();
        using (var db = UsbSecureDatabase.OpenAndMigrate(f.DbPath))
        {
            f.SeedDefaults(db);
            seed?.Invoke(db, f);
        }
        var settings = new ApiSettings
        {
            DatabasePath = f.DbPath,
            HttpsPort = 0,
            LoopbackOnly = true,
            TrustedCaCertificateFiles = ["(in-memory)"],
            RevocationMode = "NoCheck",                // no CRL server in tests …
            AllowNoRevocationCheckForTesting = true,   // … explicitly allowed here only
            TpmAttestationPolicyOids = [TestPki.TpmPolicyOid],
        };
        f._app = SecurityApiHost.Build(settings, new SecurityApiDependencies(f.ServerCert, [f.Pki.RootPublic], f._signer, f.Directory, new TestUsers(Alice)));
        await f._app.StartAsync().ConfigureAwait(false);
        var address = f._app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        f.BaseUri = new Uri(address.Replace("0.0.0.0", "127.0.0.1", StringComparison.Ordinal));
        return f;
    }

    public void RegisterComputer(SqliteConnection db, int id, DirectoryObjectId adId, X509Certificate2 cert, string status = "Active", bool tpm = true)
    {
        db.Run("INSERT INTO AuthorizedComputers (ComputerId, AdComputerObjectId, DnsName, Status, TrustLevel) VALUES (:i, :a, :n, :s, 'Strict');",
            (":i", id), (":a", adId.ToString()), (":n", cert.GetNameInfo(X509NameType.SimpleName, false)), (":s", status));
        db.Run("""
            INSERT INTO MachineCertificates (ComputerId, Purpose, ThumbprintSha256, IssuerDn, SerialNumber, NotBeforeUtc, NotAfterUtc, TpmAttested, PublicKey, Status)
            VALUES (:c, 'MachineAuth', :t, :iss, :sn, :nb, :na, :tpm, :pk, 'Active');
            """, (":c", id), (":t", cert.GetCertHashString(HashAlgorithmName.SHA256)), (":iss", cert.Issuer), (":sn", cert.SerialNumber),
            (":nb", new DateTimeOffset(cert.NotBefore.ToUniversalTime())), (":na", new DateTimeOffset(cert.NotAfter.ToUniversalTime())), (":tpm", tpm), (":pk", cert.PublicKey.EncodedKeyValue.RawData));
    }

    private void SeedDefaults(SqliteConnection db)
    {
        db.Execute("""
            INSERT INTO Roles (RoleId, Name) VALUES (1, 'Administrator');
            INSERT INTO Administrators (AdministratorId, AdUserObjectId, DisplayName, RoleId) VALUES (1, '99999999-0000-0000-0000-000000000001', 'IT Admin', 1);
            INSERT INTO USBDevices (DeviceId, FormatVersion, AlgorithmSuite, Status, CurrentKeyVersion, InitializedUtc)
              VALUES ('dddddddd-0000-0000-0000-000000000001', 1, 1, 'Active', 1, '2026-12-01T00:00:00.000Z');
            INSERT INTO SecurityPolicies (RuleId, Effect, SubjectKind, SubjectObjectId, DeviceScope, Rights, CreatedByAdministratorId)
              VALUES ('eeeeeeee-0000-0000-0000-000000000001', 'Allow', 'User', '11111111-1111-1111-1111-111111111111', 'AnyRegisteredDevice', 3, 1);
            """);
        RegisterComputer(db, 1, Pc1, Machine1);
    }

    public HttpClient Client(X509Certificate2? clientCert)
    {
        var handler = new HttpClientHandler
        {
            ClientCertificateOptions = ClientCertificateOption.Manual,
            // Pin the test server certificate exactly (the real client pins the SARC CA).
            ServerCertificateCustomValidationCallback = (_, cert, _, _) => cert is not null && cert.RawData.AsSpan().SequenceEqual(ServerCert.RawData),
        };
        if (clientCert is not null) { handler.ClientCertificates.Add(clientCert); }
        return new HttpClient(handler) { BaseAddress = BaseUri, Timeout = TimeSpan.FromSeconds(20) };
    }

    public LeaseClient NewLeaseClient(Guid session, DirectoryObjectId computer) =>
        new(session, Device, computer.Value, Verifier, new SystemMonotonicClock(), new SARC.USB.Security.Core.Sessions.SessionOptions());

    public static async Task<(int Status, LeaseResponseWire Body)> PostLease(HttpClient http, LeaseRequest request)
    {
        using var resp = await http.PostAsJsonAsync("/v1/lease", LeaseRequestWire.From(request)).ConfigureAwait(false);
        var body = await resp.Content.ReadFromJsonAsync<LeaseResponseWire>().ConfigureAwait(false);
        return ((int)resp.StatusCode, body!);
    }

    public SqliteConnection OpenDb() => SqliteConnection.Open(DbPath);

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync().ConfigureAwait(false);
        await _app.DisposeAsync().ConfigureAwait(false);
        _signer.Dispose();
        Verifier.Dispose();
        foreach (var p in new[] { DbPath, DbPath + "-wal", DbPath + "-shm" }) { try { File.Delete(p); } catch (IOException) { } }
    }
}
