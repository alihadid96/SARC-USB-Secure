using SARC.USB.Data.Sqlite;
using SARC.USB.Security.Core.Leases;

namespace SARC.USB.Data;

/// <summary>
/// Replay guard stored in the server database (tables LeaseSequences, SeenNonces). Each check runs in one
/// BEGIN IMMEDIATE transaction, so concurrent requests cannot both pass, and a restart forgets nothing.
/// </summary>
public sealed class SqliteReplayGuard : IReplayGuard
{
    private readonly SqliteConnection _db;
    private readonly TimeSpan _nonceRetention;

    public SqliteReplayGuard(SqliteConnection db, TimeSpan nonceRetention)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(nonceRetention, TimeSpan.Zero);
        _db = db;
        _nonceRetention = nonceRetention;
    }

    public ReplayCheckResult CheckAndRecord(LeaseRequest request, DateTimeOffset serverNowUtc)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.ClientNonce is not { Length: LeaseRequest.NonceLength } || request.ClientNonce.All(b => b == 0))
        {
            return ReplayCheckResult.InvalidNonce;
        }
        if (request.RequestSequence > long.MaxValue) { return ReplayCheckResult.SequenceNotIncreasing; }

        return _db.InImmediateTransaction(() =>
        {
            _db.Run("DELETE FROM SeenNonces WHERE SeenUtcTicks < :cutoff;", (":cutoff", (serverNowUtc - _nonceRetention).UtcTicks));

            using (var seen = _db.Prepare("SELECT 1 FROM SeenNonces WHERE Nonce = :n;").Bind(":n", request.ClientNonce))
            {
                if (seen.Step()) { return ReplayCheckResult.NonceReused; }
            }

            using (var last = _db.Prepare("SELECT LastRequestSequence FROM LeaseSequences WHERE SessionId = :s;").Bind(":s", request.SessionId))
            {
                if (last.Step() && (ulong)last.GetInt64(0) >= request.RequestSequence) { return ReplayCheckResult.SequenceNotIncreasing; }
            }

            _db.Run("INSERT INTO SeenNonces (Nonce, SeenUtcTicks) VALUES (:n, :t);", (":n", request.ClientNonce), (":t", serverNowUtc.UtcTicks));
            _db.Run("INSERT OR IGNORE INTO LeaseSequences (SessionId, LastRequestSequence) VALUES (:s, 0);", (":s", request.SessionId));
            _db.Run("UPDATE LeaseSequences SET LastRequestSequence = :q WHERE SessionId = :s;", (":q", (long)request.RequestSequence), (":s", request.SessionId));
            return ReplayCheckResult.Accepted;
        });
    }

    public ulong NextLeaseSequence(Guid sessionId) => _db.InImmediateTransaction(() =>
    {
        _db.Run("INSERT OR IGNORE INTO LeaseSequences (SessionId, LastRequestSequence) VALUES (:s, 0);", (":s", sessionId));
        _db.Run("UPDATE LeaseSequences SET LastLeaseSequence = LastLeaseSequence + 1 WHERE SessionId = :s;", (":s", sessionId));
        using var q = _db.Prepare("SELECT LastLeaseSequence FROM LeaseSequences WHERE SessionId = :s;").Bind(":s", sessionId);
        q.Step();
        return (ulong)q.GetInt64(0);
    });

    /// <summary>
    /// Deliberately keeps the session's sequence row: deleting it would let a captured request for this
    /// session be replayed once its nonce ages out of SeenNonces. Rows are a few bytes each.
    /// </summary>
    public void EndSession(Guid sessionId) { }
}
