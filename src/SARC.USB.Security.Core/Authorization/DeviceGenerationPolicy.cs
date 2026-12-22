namespace SARC.USB.Security.Core.Authorization;

public enum GenerationCheckResult
{
    /// <summary>Header matches the last committed generation.</summary>
    Committed = 0,

    /// <summary>Header matches the pending generation: the last session ended without a clean lock. Allowed; run a consistency scan.</summary>
    PendingAfterUncleanEnd,

    /// <summary>Header is older than the server's record: an old copy of the device was restored or cloned. Deny and alert.</summary>
    RollbackDetected,

    /// <summary>Header is newer than anything the server issued: forged or out-of-band modification. Deny and alert.</summary>
    AheadOfServer,
}

/// <summary>
/// Server-side rollback detection (EncryptionDesign §3.5). Works because unlocking is always online:
/// the server remembers the last generation it committed and any generation it allowed to start.
/// Only meaningful after the device header's MAC has been verified.
/// </summary>
public static class DeviceGenerationPolicy
{
    public static GenerationCheckResult Check(long headerGeneration, long committedGeneration, long? pendingGeneration)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(committedGeneration);
        if (pendingGeneration is { } p && p != committedGeneration + 1)
        {
            throw new ArgumentException("Pending generation must be committed + 1.", nameof(pendingGeneration));
        }

        if (headerGeneration == committedGeneration) { return GenerationCheckResult.Committed; }
        if (pendingGeneration is { } pending && headerGeneration == pending) { return GenerationCheckResult.PendingAfterUncleanEnd; }
        return headerGeneration < committedGeneration ? GenerationCheckResult.RollbackDetected : GenerationCheckResult.AheadOfServer;
    }

    public static bool IsAllowed(GenerationCheckResult result) =>
        result is GenerationCheckResult.Committed or GenerationCheckResult.PendingAfterUncleanEnd;
}
