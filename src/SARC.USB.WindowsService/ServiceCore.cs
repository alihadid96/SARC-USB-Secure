using System.Runtime.Versioning;
using Microsoft.Extensions.Options;
using SARC.USB.Ipc;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Platform.Windows;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.WindowsService;

/// <summary>Settings from appsettings.json (later: pushed by the central server). Never holds secrets.</summary>
public sealed class ServiceSettings
{
    public string ServerUrl { get; set; } = "";
    public string MachineAuthTemplateOid { get; set; } = "";
    public string KeyReleaseTemplateOid { get; set; } = "";

    /// <summary>"SarcOnly" (default, decision 2026-12-22) or "AuditOnly" (pilot: report but do not block).</summary>
    public string UsbEnforcement { get; set; } = "SarcOnly";

    public UsbEnforcementMode ParsedUsbEnforcement =>
        Enum.TryParse<UsbEnforcementMode>(UsbEnforcement, true, out var m) ? m : UsbEnforcementMode.SarcOnly; // unknown value ⇒ strictest
}

/// <summary>Latest known state, shared between the watchers and the pipe server.</summary>
public sealed class StatusStore
{
    private readonly object _gate = new();
    private IReadOnlyList<DriveInfoDto> _drives = [];
    private ReadinessReport? _readiness;
    private readonly List<DriveInfoDto> _blocked = [];

    public IReadOnlyList<DriveInfoDto> Drives { get { lock (_gate) { return _drives; } } }
    public ReadinessReport? Readiness { get { lock (_gate) { return _readiness; } } }

    public void SetReadiness(ReadinessReport report) { lock (_gate) { _readiness = report; } }

    /// <summary>Drives blocked in the last 10 minutes, newest first.</summary>
    public IReadOnlyList<DriveInfoDto> RecentlyBlocked
    {
        get
        {
            lock (_gate)
            {
                _blocked.RemoveAll(b => b.BlockedUtc < DateTimeOffset.UtcNow.AddMinutes(-10));
                return _blocked.OrderByDescending(b => b.BlockedUtc).ToList();
            }
        }
    }

    public void AddBlocked(DriveInfoDto drive) { lock (_gate) { _blocked.Add(drive); } }

    /// <summary>Replaces the drive list and returns what appeared and disappeared.</summary>
    public (IReadOnlyList<DriveInfoDto> Added, IReadOnlyList<DriveInfoDto> Removed) SetDrives(IReadOnlyList<DriveInfoDto> drives)
    {
        lock (_gate)
        {
            var added = drives.Where(d => !_drives.Any(o => o.Root == d.Root && o.DeviceId == d.DeviceId && o.Status == d.Status)).ToList();
            var removed = _drives.Where(o => !drives.Any(d => d.Root == o.Root && d.DeviceId == o.DeviceId && d.Status == o.Status)).ToList();
            _drives = drives;
            return (added, removed);
        }
    }
}

/// <summary>Runs the built-in readiness check at start-up and every 6 hours (ADR-0006).</summary>
[SupportedOSPlatform("windows")]
public sealed class ReadinessMonitor(StatusStore store, IOptions<ServiceSettings> settings, ILogger<ReadinessMonitor> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
        do
        {
            try
            {
                var probe = new WindowsReadinessProbe(new CertificateTemplateOptions
                {
                    MachineAuthTemplateOid = settings.Value.MachineAuthTemplateOid,
                    KeyReleaseTemplateOid = settings.Value.KeyReleaseTemplateOid,
                });
                var report = ReadinessEvaluator.Evaluate(probe.Collect(), new ReadinessOptions(), DateTimeOffset.UtcNow);
                store.SetReadiness(report);
                Log.Readiness(log, report.Verdict, string.Join(", ", report.Checks.Where(c => c.Status != CheckStatus.Pass).Select(c => $"{c.Id}={c.Status}")));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Log.ReadinessFailed(log, ex);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }
}

/// <summary>
/// Detects USB storage every second, identifies SARC drives by their header (section 9, steps 2–3) and, in SARC-only
/// mode, blocks every other USB storage volume (decision 2026-12-22). This is the second layer; the first is the
/// Windows "deny removable storage" Group Policy (docs/GroupPolicy-USB.ar.md).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DriveWatcher(StatusStore store, IOptions<ServiceSettings> settings, ILogger<DriveWatcher> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Log.UsbMode(log, settings.Value.ParsedUsbEnforcement);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        do
        {
            try { Scan(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.ScanFailed(log, ex); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private void Scan()
    {
        var mode = settings.Value.ParsedUsbEnforcement;
        var drives = new List<DriveInfoDto>();
        foreach (var d in RemovableDriveScanner.Scan())
        {
            var kind = d.Status switch
            {
                DriveStatus.SarcEncrypted => UsbVolumeKind.Sarc,
                DriveStatus.Damaged => UsbVolumeKind.DamagedSarcHeader,
                _ => UsbVolumeKind.NotSarc,
            };
            switch (UsbAdmissionPolicy.Decide(kind, mode))
            {
                case UsbAdmission.Block:
                    var result = UsbVolumes.Block(d.Root);
                    var blocked = d with { Status = DriveStatus.Blocked, BlockedUtc = DateTimeOffset.UtcNow };
                    store.AddBlocked(blocked);
                    Log.DriveBlocked(log, d.Root, d.Label ?? "", d.TotalBytes, d.IsUsbFixedDisk, result);
                    if (result == BlockResult.Failed) { drives.Add(blocked with { Problem = "Block failed" }); }
                    break;
                case UsbAdmission.ReportOnly:
                    Log.DriveWouldBeBlocked(log, d.Root, d.Label ?? "", d.TotalBytes);
                    drives.Add(d);
                    break;
                default:
                    drives.Add(d);
                    break;
            }
        }
        var (added, removed) = store.SetDrives(drives);
        foreach (var a in added) { Log.DriveInserted(log, a.Root, a.Status, a.DeviceId); }
        foreach (var r in removed) { Log.DriveRemoved(log, r.Root, r.DeviceId); }
    }
}

/// <summary>Structured log events (section 15). Never logs keys, tokens or file contents.</summary>
internal static partial class Log
{
    [LoggerMessage(1001, LogLevel.Information, "USB inserted: {Root} status={Status} deviceId={DeviceId}")]
    public static partial void DriveInserted(ILogger logger, string root, DriveStatus status, Guid? deviceId);

    [LoggerMessage(1002, LogLevel.Information, "USB removed: {Root} deviceId={DeviceId}")]
    public static partial void DriveRemoved(ILogger logger, string root, Guid? deviceId);

    [LoggerMessage(1004, LogLevel.Warning, "Blocked non-SARC USB storage {Root} label={Label} bytes={Bytes} usbDisk={UsbDisk} result={Result}")]
    public static partial void DriveBlocked(ILogger logger, string root, string label, long bytes, bool usbDisk, BlockResult result);

    [LoggerMessage(1005, LogLevel.Warning, "AUDIT ONLY: non-SARC USB storage {Root} label={Label} bytes={Bytes} would be blocked")]
    public static partial void DriveWouldBeBlocked(ILogger logger, string root, string label, long bytes);

    [LoggerMessage(1006, LogLevel.Information, "USB enforcement mode: {Mode}")]
    public static partial void UsbMode(ILogger logger, UsbEnforcementMode mode);

    [LoggerMessage(1003, LogLevel.Warning, "Drive scan failed")]
    public static partial void ScanFailed(ILogger logger, Exception ex);

    [LoggerMessage(1010, LogLevel.Information, "Readiness: {Verdict}; not passing: {NotPassing}")]
    public static partial void Readiness(ILogger logger, ReadinessVerdict verdict, string notPassing);

    [LoggerMessage(1011, LogLevel.Error, "Readiness check failed")]
    public static partial void ReadinessFailed(ILogger logger, Exception ex);

    [LoggerMessage(1020, LogLevel.Information, "Local client request {Type} from {User}")]
    public static partial void ClientRequest(ILogger logger, IpcRequestType type, string user);

    [LoggerMessage(1021, LogLevel.Warning, "Local client connection rejected: {Reason}")]
    public static partial void ClientRejected(ILogger logger, string reason);

    [LoggerMessage(1022, LogLevel.Critical, "Cannot create the service pipe. Another process may be holding the pipe name.")]
    public static partial void PipeCreateFailed(ILogger logger, Exception ex);
}
