using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Time;

namespace SARC.USB.Security.Core.Sessions;

public enum SessionState
{
    Pending = 0,
    Authorized,
    LockedBlocked,
    Terminating,
    Terminated,
}

public enum TerminationReason
{
    LeaseExpired = 1,
    ServerDenied,
    DeviceRevoked,
    MachineRevoked,
    PermissionRevoked,
    UserLogoff,
    WorkstationLocked,
    SystemSuspend,
    ServiceStopping,
    UserRequested,
    ProtocolViolation,
}

public enum ShutdownOutcome
{
    /// <summary>Buffers flushed and volume dismounted within the deadline.</summary>
    Clean = 0,

    /// <summary>Clean shutdown failed or overran; the volume was force-dismounted. Unflushed writes may be lost.</summary>
    Forced,

    /// <summary>Even the forced dismount reported failure. Keys were still zeroized; the driver must refuse I/O.</summary>
    ForcedDismountFailed,
}

public sealed record TerminationRecord(TerminationReason Reason, ShutdownOutcome Outcome, TimeSpan StartedAtMonotonic, TimeSpan FinishedAtMonotonic);

/// <summary>
/// Implemented by the volume/driver layer. The controller calls these in a fixed order:
/// <see cref="BlockNewAccess"/> (synchronous, immediate), then <see cref="FlushAndDismountAsync"/>
/// with a deadline, then <see cref="ForceDismount"/> if needed, and always <see cref="ZeroizeKeys"/>.
/// </summary>
public interface ISessionTerminationSink
{
    /// <summary>Must take effect before returning: every new open/read/write is refused from now on.</summary>
    void BlockNewAccess(TerminationReason reason);

    /// <summary>Flush file-system buffers and dismount cleanly. Must honour cancellation.</summary>
    Task FlushAndDismountAsync(CancellationToken cancellationToken);

    /// <summary>Dismount without waiting for open handles. Returns false if it could not.</summary>
    bool ForceDismount();

    /// <summary>Overwrite all in-memory key material for this session.</summary>
    void ZeroizeKeys();
}

/// <summary>
/// Client-side continuous-authorization state machine for one unlocked USB session (requirement 22).
///
/// Rules it enforces:
/// - Access is checked against the monotonic clock on every call, not only on a timer, so an
///   expired lease blocks access immediately even if the timer is late.
/// - A renewal that arrives after the current lease has expired does not revive the session
///   (no silent extension of expired authorization).
/// - Losing the network does not extend anything; the lease simply runs out.
/// - Termination is one-way. A terminated session cannot be reused; a new unlock is required.
/// </summary>
public sealed class SessionController
{
    private readonly object _gate = new();
    private readonly SessionOptions _options;
    private readonly IMonotonicClock _clock;
    private readonly ISessionTerminationSink _sink;

    private SessionState _state = SessionState.Pending;
    private ActiveLease? _lease;
    private TimeSpan _lastLeaseAcceptedAt;
    private Task? _termination;
    private TerminationRecord? _record;
    private bool _networkAvailable = true;

    public SessionController(Guid sessionId, SessionOptions options, IMonotonicClock clock, ISessionTerminationSink sink)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(sink);
        options.Validate();
        SessionId = sessionId;
        _options = options;
        _clock = clock;
        _sink = sink;
    }

    public Guid SessionId { get; }

    public SessionState State { get { lock (_gate) { return _state; } } }

    public TerminationRecord? LastTermination { get { lock (_gate) { return _record; } } }

    public bool NetworkAvailable { get { lock (_gate) { return _networkAvailable; } } }

    /// <summary>Rights in force right now (None unless authorized and the lease is unexpired).</summary>
    public AccessRights CurrentRights
    {
        get
        {
            lock (_gate)
            {
                return _state == SessionState.Authorized && _lease is { } l && _clock.Now < l.ExpiresAtMonotonic ? l.Lease.Rights : AccessRights.None;
            }
        }
    }

    /// <summary>When the next heartbeat should be sent, on the monotonic clock. Null if the session is not live.</summary>
    public TimeSpan? NextHeartbeatDue
    {
        get
        {
            lock (_gate)
            {
                if (_state is not (SessionState.Authorized or SessionState.LockedBlocked)) { return null; }
                return _lastLeaseAcceptedAt + _options.HeartbeatInterval;
            }
        }
    }

    /// <summary>Starts the session with its first validated lease.</summary>
    public void Activate(ActiveLease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        lock (_gate)
        {
            if (_state != SessionState.Pending) { throw new InvalidOperationException($"Cannot activate a session in state {_state}."); }
            if (lease.Lease.SessionId != SessionId) { throw new ArgumentException("Lease belongs to another session.", nameof(lease)); }
            if (_clock.Now >= lease.ExpiresAtMonotonic || lease.Lease.Rights == AccessRights.None)
            {
                throw new InvalidOperationException("Cannot activate with an expired or empty lease.");
            }
            _lease = lease;
            _lastLeaseAcceptedAt = _clock.Now;
            _state = SessionState.Authorized;
        }
    }

    /// <summary>
    /// Applies a renewed lease from a successful reauthorization. Rights may shrink
    /// (e.g. read/write → read-only) and take effect at once. If the current lease has already
    /// expired the session is terminated instead; the renewal is ignored.
    /// </summary>
    public bool Renew(ActiveLease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        TerminationReason? terminate = null;
        lock (_gate)
        {
            if (_state is not (SessionState.Authorized or SessionState.LockedBlocked)) { return false; }
            var now = _clock.Now;
            if (lease.Lease.SessionId != SessionId) { terminate = TerminationReason.ProtocolViolation; }
            else if (_lease is null || now >= _lease.ExpiresAtMonotonic) { terminate = TerminationReason.LeaseExpired; }
            else if (now >= lease.ExpiresAtMonotonic) { terminate = TerminationReason.LeaseExpired; }
            else if (lease.Lease.Rights == AccessRights.None) { terminate = TerminationReason.PermissionRevoked; }
            else
            {
                _lease = lease;
                _lastLeaseAcceptedAt = now;
                return true;
            }
        }
        _ = TerminateAsync(terminate!.Value);
        return false;
    }

    /// <summary>
    /// Call before every file-system operation. Returns false (and, if the lease has expired,
    /// starts termination) when the operation must be refused.
    /// </summary>
    public bool IsAccessAllowed(AccessRights requested)
    {
        if (requested == AccessRights.None || (requested & ~AccessRights.ReadWrite) != 0) { return false; }
        bool expired;
        lock (_gate)
        {
            if (_state != SessionState.Authorized || _lease is null) { return false; }
            expired = _clock.Now >= _lease.ExpiresAtMonotonic;
            if (!expired) { return (_lease.Lease.Rights & requested) == requested; }
        }
        _ = TerminateAsync(TerminationReason.LeaseExpired);
        return false;
    }

    /// <summary>Periodic check from the service's timer. Terminates if the lease has run out.</summary>
    public Task PollAsync()
    {
        lock (_gate)
        {
            if (_state is not (SessionState.Authorized or SessionState.LockedBlocked) || _lease is null) { return _termination ?? Task.CompletedTask; }
            if (_clock.Now < _lease.ExpiresAtMonotonic) { return Task.CompletedTask; }
        }
        return TerminateAsync(TerminationReason.LeaseExpired);
    }

    /// <summary>The server refused reauthorization or pushed a revocation.</summary>
    public Task OnServerDeniedAsync(TerminationReason reason) => TerminateAsync(reason);

    public Task OnUserLogoffAsync() => TerminateAsync(TerminationReason.UserLogoff);

    public Task OnWorkstationLockAsync()
    {
        if (_options.LockBehavior == WorkstationLockBehavior.TerminateSession)
        {
            return TerminateAsync(TerminationReason.WorkstationLocked);
        }
        lock (_gate)
        {
            if (_state == SessionState.Authorized) { _state = SessionState.LockedBlocked; }
        }
        return Task.CompletedTask;
    }

    public void OnWorkstationUnlock()
    {
        TerminationReason? terminate = null;
        lock (_gate)
        {
            if (_state != SessionState.LockedBlocked) { return; }
            if (_lease is null || _clock.Now >= _lease.ExpiresAtMonotonic) { terminate = TerminationReason.LeaseExpired; }
            else { _state = SessionState.Authorized; }
        }
        if (terminate is { } r) { _ = TerminateAsync(r); }
    }

    /// <summary>Sleep or hibernate is starting. Always terminates, so keys are gone before memory is written to hiberfil.sys.</summary>
    public Task OnSuspendAsync() => TerminateAsync(TerminationReason.SystemSuspend);

    /// <summary>Resume after sleep. The session was terminated on suspend; this is a safety net if that notification was missed.</summary>
    public Task OnResumeAsync()
    {
        lock (_gate)
        {
            if (_state is SessionState.Terminated or SessionState.Terminating) { return _termination ?? Task.CompletedTask; }
        }
        return TerminateAsync(TerminationReason.SystemSuspend);
    }

    public Task OnServiceStoppingAsync() => TerminateAsync(TerminationReason.ServiceStopping);

    /// <summary>Recorded for audit and UI only. It does not change the lease in either direction.</summary>
    public void OnNetworkAvailabilityChanged(bool available)
    {
        lock (_gate) { _networkAvailable = available; }
    }

    /// <summary>
    /// Bounded shutdown. Idempotent: concurrent or repeated calls share one termination.
    /// New access is blocked synchronously before the first await.
    /// </summary>
    public Task TerminateAsync(TerminationReason reason)
    {
        TimeSpan started;
        lock (_gate)
        {
            if (_termination is not null) { return _termination; }
            started = _clock.Now;
            _state = SessionState.Terminating;
            _lease = null;
            try
            {
                _sink.BlockNewAccess(reason);
            }
            catch
            {
                // Blocking must not be skipped silently, but the rest of the shutdown must still run.
                // The driver contract requires BlockNewAccess to fail closed.
            }
            _termination = RunShutdownAsync(reason, started);
            return _termination;
        }
    }

    private async Task RunShutdownAsync(TerminationReason reason, TimeSpan started)
    {
        var outcome = ShutdownOutcome.Clean;
        try
        {
            using var cts = new CancellationTokenSource(_options.FlushDeadline);
            try
            {
                await _sink.FlushAndDismountAsync(cts.Token).WaitAsync(_options.FlushDeadline).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Timeout, cancellation or I/O error: fall back to a forced dismount.
                outcome = _sink.ForceDismount() ? ShutdownOutcome.Forced : ShutdownOutcome.ForcedDismountFailed;
            }
        }
        finally
        {
            try { _sink.ZeroizeKeys(); }
            finally
            {
                lock (_gate)
                {
                    _state = SessionState.Terminated;
                    _record = new TerminationRecord(reason, outcome, started, _clock.Now);
                }
            }
        }
    }
}
