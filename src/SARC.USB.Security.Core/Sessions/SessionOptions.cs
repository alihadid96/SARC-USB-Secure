namespace SARC.USB.Security.Core.Sessions;

/// <summary>What happens to an unlocked USB session when the Windows workstation locks.</summary>
public enum WorkstationLockBehavior
{
    /// <summary>End the session; the user must unlock the USB again after unlocking Windows. Default.</summary>
    TerminateSession = 0,

    /// <summary>Refuse all file access while locked; heartbeats continue and access resumes on unlock if the lease is still valid.</summary>
    BlockAccessWhileLocked = 1,
}

/// <summary>
/// Session timing and behaviour (requirement 22). Values are validated so that a
/// misconfiguration fails at start-up instead of quietly weakening the controls.
/// </summary>
public sealed record SessionOptions
{
    /// <summary>Hard upper bound on any lease, whatever the configuration or server says.</summary>
    public static readonly TimeSpan AbsoluteMaxLease = TimeSpan.FromMinutes(5);

    public TimeSpan HeartbeatInterval { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan LeaseDuration { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Longest the bounded shutdown waits for a clean flush and dismount before forcing it.</summary>
    public TimeSpan FlushDeadline { get; init; } = TimeSpan.FromSeconds(10);

    public WorkstationLockBehavior LockBehavior { get; init; } = WorkstationLockBehavior.TerminateSession;

    public void Validate()
    {
        if (HeartbeatInterval < TimeSpan.FromSeconds(5)) { throw new InvalidOperationException("HeartbeatInterval must be at least 5 seconds."); }
        if (LeaseDuration > AbsoluteMaxLease) { throw new InvalidOperationException($"LeaseDuration must not exceed {AbsoluteMaxLease}."); }
        // One missed heartbeat must not drop a healthy session, but a lease must not outlive two missed heartbeats by much.
        if (LeaseDuration < HeartbeatInterval * 2) { throw new InvalidOperationException("LeaseDuration must be at least twice the HeartbeatInterval."); }
        if (FlushDeadline < TimeSpan.FromSeconds(1) || FlushDeadline > TimeSpan.FromSeconds(60)) { throw new InvalidOperationException("FlushDeadline must be between 1 and 60 seconds."); }
        if (!Enum.IsDefined(LockBehavior)) { throw new InvalidOperationException("Unknown LockBehavior."); }
    }
}
