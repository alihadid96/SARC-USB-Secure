namespace SARC.USB.Security.Core.Authorization;

/// <summary>How the workstation treats USB storage that is not a SARC drive (decision 2026-12-22: SARC drives only).</summary>
public enum UsbEnforcementMode
{
    /// <summary>Only SARC-encrypted drives may be used; every other USB storage volume is blocked. Default.</summary>
    SarcOnly = 0,

    /// <summary>Pilot mode: non-SARC drives are logged and reported but not blocked.</summary>
    AuditOnly = 1,
}

/// <summary>What the service found on a USB storage volume.</summary>
public enum UsbVolumeKind
{
    NotSarc = 0,
    Sarc,
    DamagedSarcHeader,
}

public enum UsbAdmission
{
    /// <summary>SARC drive: left alone. Its raw contents are ciphertext; access goes through the unlock flow.</summary>
    Allow = 0,

    /// <summary>Must be blocked now.</summary>
    Block,

    /// <summary>Would be blocked; mode is AuditOnly so it is only reported.</summary>
    ReportOnly,
}

/// <summary>
/// Decides whether a USB storage volume may stay mounted. A damaged or tampered SARC header is treated like a
/// foreign drive: it cannot be verified, so it is not trusted.
/// </summary>
public static class UsbAdmissionPolicy
{
    public static UsbAdmission Decide(UsbVolumeKind kind, UsbEnforcementMode mode)
    {
        if (!Enum.IsDefined(mode)) { throw new ArgumentOutOfRangeException(nameof(mode)); }
        if (kind == UsbVolumeKind.Sarc) { return UsbAdmission.Allow; }
        return mode == UsbEnforcementMode.SarcOnly ? UsbAdmission.Block : UsbAdmission.ReportOnly;
    }
}
