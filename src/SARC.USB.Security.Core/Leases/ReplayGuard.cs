namespace SARC.USB.Security.Core.Leases;

public enum ReplayCheckResult
{
    Accepted = 0,
    InvalidNonce,
    NonceReused,
    SequenceNotIncreasing,
}

/// <summary>
/// Server-side replay protection and per-session lease sequencing (ADR-0003).
/// Implementations: <see cref="InMemoryReplayGuard"/> (tests, single process) and the SQLite-backed
/// guard in SARC.USB.Data (production; survives restarts).
/// </summary>
public interface IReplayGuard
{
    /// <summary>Atomically checks the nonce and sequence and records them if accepted.</summary>
    ReplayCheckResult CheckAndRecord(LeaseRequest request, DateTimeOffset serverNowUtc);

    /// <summary>Returns the next strictly increasing lease sequence number for the session (starting at 1).</summary>
    ulong NextLeaseSequence(Guid sessionId);

    /// <summary>Called when a session ends. Implementations may keep sequence state to keep blocking replays.</summary>
    void EndSession(Guid sessionId);
}

/// <summary>
/// Server-side protection against replayed lease requests (requirement 22).
/// Relies only on client nonces and per-session sequence numbers, never on client timestamps,
/// because the client clock is untrusted.
///
/// In-memory: correct for one process only and forgets everything on restart. Production uses
/// the SQLite-backed guard in SARC.USB.Data.
/// </summary>
public sealed class InMemoryReplayGuard : IReplayGuard
{
    private readonly object _gate = new();
    private readonly Dictionary<Guid, ulong> _lastSequence = new();
    private readonly Dictionary<Guid, ulong> _leaseSequence = new();
    private readonly Dictionary<string, DateTimeOffset> _seenNonces = new(StringComparer.Ordinal);
    private readonly Queue<(string Nonce, DateTimeOffset Seen)> _nonceOrder = new();
    private readonly TimeSpan _nonceRetention;

    /// <param name="nonceRetention">
    /// How long nonces are remembered. Must exceed the longest possible lease so that a captured
    /// request cannot be replayed while any lease derived from it could still matter.
    /// </param>
    public InMemoryReplayGuard(TimeSpan nonceRetention)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(nonceRetention, TimeSpan.Zero);
        _nonceRetention = nonceRetention;
    }

    public ReplayCheckResult CheckAndRecord(LeaseRequest request, DateTimeOffset serverNowUtc)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.ClientNonce is not { Length: LeaseRequest.NonceLength } || request.ClientNonce.All(b => b == 0))
        {
            return ReplayCheckResult.InvalidNonce;
        }
        var nonceKey = Convert.ToHexString(request.ClientNonce);

        lock (_gate)
        {
            Evict(serverNowUtc);

            if (_seenNonces.ContainsKey(nonceKey)) { return ReplayCheckResult.NonceReused; }
            if (_lastSequence.TryGetValue(request.SessionId, out var last) && request.RequestSequence <= last)
            {
                return ReplayCheckResult.SequenceNotIncreasing;
            }

            _lastSequence[request.SessionId] = request.RequestSequence;
            _seenNonces[nonceKey] = serverNowUtc;
            _nonceOrder.Enqueue((nonceKey, serverNowUtc));
            return ReplayCheckResult.Accepted;
        }
    }

    public ulong NextLeaseSequence(Guid sessionId)
    {
        lock (_gate)
        {
            var next = checked((_leaseSequence.TryGetValue(sessionId, out var last) ? last : 0UL) + 1);
            _leaseSequence[sessionId] = next;
            return next;
        }
    }

    public void EndSession(Guid sessionId)
    {
        lock (_gate)
        {
            _lastSequence.Remove(sessionId);
            _leaseSequence.Remove(sessionId);
        }
    }

    private void Evict(DateTimeOffset now)
    {
        while (_nonceOrder.Count > 0 && now - _nonceOrder.Peek().Seen > _nonceRetention)
        {
            var (nonce, _) = _nonceOrder.Dequeue();
            _seenNonces.Remove(nonce);
        }
    }
}
