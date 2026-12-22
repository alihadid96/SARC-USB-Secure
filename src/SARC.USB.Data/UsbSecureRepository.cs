using System.Globalization;
using SARC.USB.Data.Sqlite;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;

namespace SARC.USB.Data;

/// <summary>A workstation known to SARC USB Secure, found through one of its registered certificates.</summary>
public sealed record ComputerRow(
    int ComputerId,
    DirectoryObjectId AdComputerObjectId,
    string Status,
    string TrustLevel,
    DateTimeOffset? CompatibilityApprovedUntilUtc,
    string? CompatibilityExceptionRef,
    bool CertificateTpmAttested);

/// <summary>
/// Reads and writes the central database for the Security API. All SQL is parameterized.
/// Maps rows to SARC.USB.Security.Core types so the same tested rules decide every request.
/// </summary>
public sealed class UsbSecureRepository(SqliteConnection db)
{
    private readonly SqliteConnection _db = db ?? throw new ArgumentNullException(nameof(db));

    /// <summary>Finds the computer that owns an <b>active</b> MachineAuth certificate with this SHA-256 thumbprint.</summary>
    public ComputerRow? FindComputerByCertificate(string thumbprintSha256)
    {
        using var q = _db.Prepare("""
            SELECT c.ComputerId, c.AdComputerObjectId, c.Status, c.TrustLevel, c.CompatibilityApprovedUntilUtc, c.CompatibilityExceptionRef, m.TpmAttested
            FROM MachineCertificates m JOIN AuthorizedComputers c ON c.ComputerId = m.ComputerId
            WHERE m.ThumbprintSha256 = :t AND m.Purpose = 'MachineAuth' AND m.Status = 'Active' AND c.DeletedUtc IS NULL;
            """).Bind(":t", thumbprintSha256.ToUpperInvariant());
        if (!q.Step()) { return null; }
        return new ComputerRow((int)q.GetInt64(0), DirectoryObjectId.Parse(q.GetString(1)!), q.GetString(2)!, q.GetString(3)!,
            ParseTime(q.GetString(4)), q.GetString(5), q.GetInt64(6) == 1);
    }

    public DeviceRecord? GetDevice(Guid deviceId)
    {
        using var q = _db.Prepare("SELECT DeviceId, OwnerAdUserObjectId, Status, CurrentKeyVersion, MaxConcurrentSessions FROM USBDevices WHERE DeviceId = :d AND DeletedUtc IS NULL;")
            .Bind(":d", deviceId);
        if (!q.Step()) { return null; }
        var owner = q.GetString(1);
        return new DeviceRecord
        {
            DeviceId = Guid.Parse(q.GetString(0)!),
            OwnerUserId = owner is null ? null : DirectoryObjectId.Parse(owner),
            State = Enum.Parse<DeviceLifecycleState>(q.GetString(2) == "Initializing" ? "Registered" : q.GetString(2)!),
            CurrentKeyVersion = (int)q.GetInt64(3),
            MaxConcurrentSessions = (int)q.GetInt64(4),
        };
    }

    public IReadOnlyList<AccessRule> GetRules()
    {
        var rules = new List<AccessRule>();
        using var q = _db.Prepare("""
            SELECT RuleId, Effect, SubjectKind, SubjectObjectId, DeviceScope, DeviceId, Rights, ValidFromUtc, ValidUntilUtc, Enabled
            FROM SecurityPolicies WHERE DeletedUtc IS NULL;
            """);
        while (q.Step())
        {
            var device = q.GetString(5);
            rules.Add(new AccessRule
            {
                RuleId = Guid.Parse(q.GetString(0)!),
                Effect = Enum.Parse<RuleEffect>(q.GetString(1)!),
                SubjectKind = Enum.Parse<SubjectKind>(q.GetString(2)!),
                SubjectId = DirectoryObjectId.Parse(q.GetString(3)!),
                DeviceScope = Enum.Parse<DeviceScopeKind>(q.GetString(4)!),
                DeviceId = device is null ? null : Guid.Parse(device),
                Rights = (AccessRights)q.GetInt64(6),
                ValidFromUtc = ParseTime(q.GetString(7)),
                ValidUntilUtc = ParseTime(q.GetString(8)),
                Enabled = q.GetInt64(9) == 1,
            });
        }
        return rules;
    }

    /// <summary>Sessions for the device that have sent a heartbeat since <paramref name="since"/>.</summary>
    public IReadOnlyList<ActiveSessionInfo> GetActiveSessions(Guid deviceId, DateTimeOffset since)
    {
        var list = new List<ActiveSessionInfo>();
        using var q = _db.Prepare("""
            SELECT s.SessionId, s.DeviceId, c.AdComputerObjectId
            FROM USBAccessSessions s JOIN AuthorizedComputers c ON c.ComputerId = s.ComputerId
            WHERE s.DeviceId = :d AND s.Status = 'Active' AND s.LastHeartbeatUtc >= :since;
            """).Bind(":d", deviceId).Bind(":since", since);
        while (q.Step())
        {
            list.Add(new ActiveSessionInfo(Guid.Parse(q.GetString(0)!), Guid.Parse(q.GetString(1)!), DirectoryObjectId.Parse(q.GetString(2)!)));
        }
        return list;
    }

    /// <summary>
    /// Records a heartbeat. Returns false if the session ID already belongs to another device, computer or user:
    /// a session cannot be taken over from a different machine.
    /// </summary>
    public bool RecordHeartbeat(Guid sessionId, Guid deviceId, int computerId, DirectoryObjectId user, AccessRights rights, DateTimeOffset now)
    {
        return _db.InImmediateTransaction(() =>
        {
            using (var q = _db.Prepare("SELECT DeviceId, ComputerId, AdUserObjectId, Status FROM USBAccessSessions WHERE SessionId = :s;").Bind(":s", sessionId))
            {
                if (q.Step())
                {
                    bool same = Guid.Parse(q.GetString(0)!) == deviceId && q.GetInt64(1) == computerId
                                && DirectoryObjectId.Parse(q.GetString(2)!) == user && q.GetString(3) == "Active";
                    if (!same) { return false; }
                    _db.Run("UPDATE USBAccessSessions SET LastHeartbeatUtc = :n, Rights = :r WHERE SessionId = :s;", (":n", now), (":r", (int)rights), (":s", sessionId));
                    return true;
                }
            }
            _db.Run("""
                INSERT INTO USBAccessSessions (SessionId, DeviceId, ComputerId, AdUserObjectId, Rights, Status, StartedUtc, LastHeartbeatUtc)
                VALUES (:s, :d, :c, :u, :r, 'Active', :n, :n);
                """, (":s", sessionId), (":d", deviceId), (":c", computerId), (":u", user.ToString()), (":r", (int)rights), (":n", now));
            return true;
        });
    }

    public void EndSession(Guid sessionId, string reason, DateTimeOffset now) =>
        _db.Run("UPDATE USBAccessSessions SET Status = 'Terminated', EndedUtc = :n, EndReason = :r WHERE SessionId = :s AND Status = 'Active';",
            (":n", now), (":r", reason), (":s", sessionId));

    /// <summary>Access log entry (section 15). Never contains keys, tokens or file contents.</summary>
    public void WriteAccessLog(Guid correlationId, string operation, Guid? deviceId, DirectoryObjectId? computer, DirectoryObjectId? user, bool? allowed, string? failureReason, DateTimeOffset now) =>
        _db.Run("""
            INSERT INTO AccessLogs (OccurredUtc, CorrelationId, Operation, DeviceId, AdComputerObjectId, AdUserObjectId, Decision, FailureReason)
            VALUES (:t, :c, :o, :d, :pc, :u, :dec, :f);
            """, (":t", now), (":c", correlationId), (":o", operation), (":d", deviceId), (":pc", computer?.ToString()), (":u", user?.ToString()),
            (":dec", allowed is null ? null : allowed.Value ? "Allow" : "Deny"), (":f", failureReason));

    private static DateTimeOffset? ParseTime(string? s) =>
        s is null ? null : DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
}
