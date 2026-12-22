using System.Security.Cryptography;
using SARC.USB.Data;
using SARC.USB.Data.Sqlite;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Data.Tests;

public static class DatabaseTests
{
    private static string TempDb() => Path.Combine(Path.GetTempPath(), $"sarcusb-{Guid.NewGuid():N}.db");

    private static void Cleanup(string path)
    {
        foreach (var f in new[] { path, path + "-wal", path + "-shm" }) { try { File.Delete(f); } catch (IOException) { } }
    }

    private static void ExpectConstraint(Action a, string because)
    {
        try { a(); }
        catch (SqliteException ex) when (ex.IsConstraintViolation) { return; }
        throw new AssertionException($"Expected a constraint violation: {because}");
    }

    /// <summary>Minimal valid rows: 2 admins, 1 computer, 1 device.</summary>
    private static void Seed(SqliteConnection db)
    {
        db.Execute("""
            INSERT INTO Roles (RoleId, Name) VALUES (1, 'RecoveryAdministrator');
            INSERT INTO Administrators (AdministratorId, AdUserObjectId, DisplayName, RoleId) VALUES
              (1, '11111111-1111-1111-1111-111111111111', 'Admin One', 1),
              (2, '22222222-2222-2222-2222-222222222222', 'Admin Two', 1);
            INSERT INTO AuthorizedComputers (ComputerId, AdComputerObjectId, DnsName, Status, TrustLevel)
              VALUES (1, 'aaaaaaaa-0000-0000-0000-000000000001', 'pc1.sarc.local', 'Active', 'Strict');
            INSERT INTO USBDevices (DeviceId, FormatVersion, AlgorithmSuite, Status, CurrentKeyVersion, InitializedUtc)
              VALUES ('dddddddd-0000-0000-0000-000000000001', 1, 1, 'Active', 1, '2026-12-22T08:00:00.000Z');
            INSERT INTO RecoveryRequests (RecoveryRequestId, DeviceId, Operation, RecoveryWorkstationComputerId, RequestedByAdministratorId, Reason, Status, ExpiresUtc)
              VALUES (1, 'dddddddd-0000-0000-0000-000000000001', 'ReleaseToRecoveryWorkstation', 1, 1, 'Employee reported access problem', 'Pending', '2999-01-01T00:00:00.000Z');
            """);
    }

    [Test(Covers = "ADR-0007: embedded SQLite, no server install")]
    public static void OpenAndMigrate_CreatesSchemaOnce()
    {
        var path = TempDb();
        try
        {
            using (var db = UsbSecureDatabase.OpenAndMigrate(path))
            {
                Assert.Equal(UsbSecureDatabase.CurrentSchemaVersion, UsbSecureDatabase.GetSchemaVersion(db));
                using var t = db.Prepare("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';");
                t.Step();
                Assert.Equal(18L, t.GetInt64(0), "Expected 18 tables: section 13 (15) + RolePermissions, LeaseSequences, SeenNonces.");
            }
            using (var again = UsbSecureDatabase.OpenAndMigrate(path)) // re-open: no error, no duplicate migration
            {
                Assert.Equal(UsbSecureDatabase.CurrentSchemaVersion, UsbSecureDatabase.GetSchemaVersion(again));
            }
            Console.WriteLine($"      SQLite library version: {SqliteConnection.LibraryVersion}");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Safety: old program never opens a newer database")]
    public static void NewerSchema_IsRefused()
    {
        var path = TempDb();
        try
        {
            using (var db = UsbSecureDatabase.OpenAndMigrate(path)) { db.Execute("PRAGMA user_version = 99;"); }
            Assert.Throws<SqliteException>(() => UsbSecureDatabase.OpenAndMigrate(path).Dispose());
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Section 13: foreign keys enforced")]
    public static void ForeignKeys_AreEnforced()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            db.Execute("INSERT INTO EncryptionKeys (KekVersionId, KeyStoreRef, Algorithm, Status) VALUES (1, 'SARC-USB-KEK-1', 'RSA-OAEP-3072', 'Active');");
            ExpectConstraint(() => db.Execute("INSERT INTO KeyVersions (DeviceId, KeyVersion, KekVersionId, WrappedDek, Status) VALUES ('no-such-device', 1, 1, x'00', 'Active');"),
                "wrapped key for an unknown device");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "AT-12 / section 32: same administrator cannot approve own recovery")]
    public static void TwoPersonRule_IsEnforcedByDatabase()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            Seed(db);
            ExpectConstraint(() => db.Execute("INSERT INTO RecoveryApprovals (RecoveryRequestId, RequestedByAdministratorId, ApproverAdministratorId, Decision) VALUES (1, 1, 1, 'Approve');"),
                "requester approving own request");
            ExpectConstraint(() => db.Execute("INSERT INTO RecoveryApprovals (RecoveryRequestId, RequestedByAdministratorId, ApproverAdministratorId, Decision) VALUES (1, 2, 1, 'Approve');"),
                "lying about who requested it (composite foreign key)");
            db.Execute("INSERT INTO RecoveryApprovals (RecoveryRequestId, RequestedByAdministratorId, ApproverAdministratorId, Decision) VALUES (1, 1, 2, 'Approve');");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Section 32: tamper-evident, undeletable audit")]
    public static void AuditEvents_AreAppendOnly()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            db.Run("INSERT INTO AuditEvents (CorrelationId, Action, EntryHash) VALUES (:c, 'Test', :h);", (":c", Guid.NewGuid()), (":h", new byte[32]));
            ExpectConstraint(() => db.Execute("UPDATE AuditEvents SET Action = 'Changed';"), "audit update");
            ExpectConstraint(() => db.Execute("DELETE FROM AuditEvents;"), "audit delete");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Section 7 / AT-15: device cannot be Active before initialization completes")]
    public static void ActiveDeviceWithoutInitialization_IsRejected()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            ExpectConstraint(() => db.Execute("INSERT INTO USBDevices (DeviceId, FormatVersion, AlgorithmSuite, Status, CurrentKeyVersion) VALUES ('x', 1, 1, 'Active', 1);"),
                "Active without InitializedUtc");
            ExpectConstraint(() => db.Execute("INSERT INTO USBDevices (DeviceId, FormatVersion, AlgorithmSuite, Status, CurrentKeyVersion, CommittedGeneration, PendingGeneration) VALUES ('y', 1, 1, 'Initializing', 1, 3, 9);"),
                "pending generation must be committed + 1");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Key management: only one active KEK")]
    public static void SecondActiveKek_IsRejected()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            db.Execute("INSERT INTO EncryptionKeys (KeyStoreRef, Algorithm, Status) VALUES ('k1', 'a', 'Active');");
            ExpectConstraint(() => db.Execute("INSERT INTO EncryptionKeys (KeyStoreRef, Algorithm, Status) VALUES ('k2', 'a', 'Active');"), "two active KEKs");
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "THREAT 26: server restart does not forget replay state")]
    public static void ReplayState_SurvivesRestart()
    {
        var path = TempDb();
        var session = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 22, 9, 0, 0, TimeSpan.Zero);
        LeaseRequest Req(ulong seq, byte[]? nonce = null) => new()
        {
            SessionId = session, DeviceId = Guid.NewGuid(), PresentedKeyVersion = 1,
            ClientNonce = nonce ?? RandomNumberGenerator.GetBytes(32), RequestSequence = seq,
        };
        try
        {
            var first = Req(5);
            using (var db = UsbSecureDatabase.OpenAndMigrate(path))
            {
                var guard = new SqliteReplayGuard(db, TimeSpan.FromMinutes(10));
                Assert.Equal(ReplayCheckResult.Accepted, guard.CheckAndRecord(first, now));
                Assert.Equal(1UL, guard.NextLeaseSequence(session));
                Assert.Equal(2UL, guard.NextLeaseSequence(session));
            }
            // "Restart": new connection, new guard.
            using (var db = UsbSecureDatabase.OpenAndMigrate(path))
            {
                var guard = new SqliteReplayGuard(db, TimeSpan.FromMinutes(10));
                Assert.Equal(ReplayCheckResult.NonceReused, guard.CheckAndRecord(first, now.AddSeconds(30)));
                Assert.Equal(ReplayCheckResult.SequenceNotIncreasing, guard.CheckAndRecord(Req(5), now.AddSeconds(30)));
                Assert.Equal(ReplayCheckResult.SequenceNotIncreasing, guard.CheckAndRecord(Req(4), now.AddSeconds(30)));
                Assert.Equal(ReplayCheckResult.Accepted, guard.CheckAndRecord(Req(6), now.AddSeconds(30)));
                Assert.Equal(3UL, guard.NextLeaseSequence(session), "Lease sequence must continue after restart.");
                guard.EndSession(session);
                Assert.Equal(ReplayCheckResult.SequenceNotIncreasing, guard.CheckAndRecord(Req(6), now.AddHours(2)),
                    "Ended session must still block old sequences after the nonce has expired.");
            }
        }
        finally { Cleanup(path); }
    }

    [Test]
    public static void InvalidNonce_IsRejectedBeforeTouchingDatabase()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            var guard = new SqliteReplayGuard(db, TimeSpan.FromMinutes(10));
            var req = new LeaseRequest { SessionId = Guid.NewGuid(), DeviceId = Guid.NewGuid(), PresentedKeyVersion = 1, ClientNonce = new byte[32], RequestSequence = 1 };
            Assert.Equal(ReplayCheckResult.InvalidNonce, guard.CheckAndRecord(req, DateTimeOffset.UtcNow));
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "T34.06 end to end with persistent guard")]
    public static void LeaseIssuer_WithSqliteGuard_RejectsReplayAfterRestart()
    {
        var path = TempDb();
        var now = new DateTimeOffset(2026, 12, 22, 9, 0, 0, TimeSpan.Zero);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var principal = ValidatedPrincipal.FromServerValidation(DirectoryObjectId.Parse("11111111-1111-1111-1111-111111111111"),
            DirectoryObjectId.Parse("aaaaaaaa-0000-0000-0000-000000000001"), [], [], IdentityValidationSource.ServerSideKerberos, new string('A', 64));
        var grant = new AccessDecision { Rights = AccessRights.ReadWrite, Reason = DecisionReason.Granted, MatchedAllowRules = [], MatchedDenyRules = [] };
        var request = new LeaseRequest { SessionId = Guid.NewGuid(), DeviceId = Guid.NewGuid(), PresentedKeyVersion = 1, ClientNonce = RandomNumberGenerator.GetBytes(32), RequestSequence = 1 };
        try
        {
            using (var db = UsbSecureDatabase.OpenAndMigrate(path))
            {
                var issuer = new LeaseIssuer(new EcdsaLeaseSigner("k1", ECDsa.Create(ECCurve.NamedCurves.nistP256)), new SqliteReplayGuard(db, TimeSpan.FromMinutes(10)), TimeSpan.FromSeconds(60));
                Assert.Equal(LeaseIssueStatus.Issued, issuer.Issue(request, principal, grant, now).Status);
            }
            using (var db = UsbSecureDatabase.OpenAndMigrate(path))
            {
                var issuer = new LeaseIssuer(new EcdsaLeaseSigner("k1", ECDsa.Create(ECCurve.NamedCurves.nistP256)), new SqliteReplayGuard(db, TimeSpan.FromMinutes(10)), TimeSpan.FromSeconds(60));
                Assert.Equal(LeaseIssueStatus.Replay, issuer.Issue(request, principal, grant, now.AddSeconds(5)).Status);
            }
        }
        finally { Cleanup(path); }
    }

    [Test(Covers = "Security: parameters are bound, never concatenated")]
    public static void HostileStringParameter_IsStoredLiterally()
    {
        var path = TempDb();
        try
        {
            using var db = UsbSecureDatabase.OpenAndMigrate(path);
            const string hostile = "x'); DROP TABLE AuditEvents; --";
            db.Run("INSERT INTO SystemConfiguration (ConfigKey, ConfigValue) VALUES (:k, :v);", (":k", "test"), (":v", hostile));
            using var q = db.Prepare("SELECT ConfigValue FROM SystemConfiguration WHERE ConfigKey = 'test';");
            Assert.True(q.Step());
            Assert.Equal(hostile, q.GetString(0));
            using var t = db.Prepare("SELECT count(*) FROM sqlite_master WHERE name = 'AuditEvents';");
            t.Step();
            Assert.Equal(1L, t.GetInt64(0));
        }
        finally { Cleanup(path); }
    }
}
