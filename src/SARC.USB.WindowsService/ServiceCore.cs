using System.Runtime.Versioning;
using Microsoft.Extensions.Options;
using SARC.USB.Ipc;
using SARC.USB.Platform.Windows;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.WindowsService;

/// <summary>Settings from appsettings.json (later: pushed by the central server). Never holds secrets.</summary>
public sealed class ServiceSettings
{
    public string ServerUrl { get; set; } = "";
    public string MachineAuthTemplateOid { get; set; } = "";
    public string KeyReleaseTemplateOid { get; set; } = "";
}

/// <summary>Latest known state, shared between the watchers and the pipe server.</summary>
public sealed class StatusStore
{
    private readonly object _gate = new();
    private IReadOnlyList<DriveInfoDto> _drives = [];
    private ReadinessReport? _readiness;

    public IReadOnlyList<DriveInfoDto> Drives { get { lock (_gate) { return _drives; } } }
    public ReadinessReport? Readiness { get { lock (_gate) { return _readiness; } } }

    public void SetReadiness(ReadinessReport report) { lock (_gate) { _readiness = report; } }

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
/// Detects removable drives every 2 seconds and identifies SARC drives by their header (section 9, steps 2–3).
/// Polling is used instead of WMI so no extra package is needed; it only reads drive roots.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DriveWatcher(StatusStore store, ILogger<DriveWatcher> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        do
        {
            try { Scan(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.ScanFailed(log, ex); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private void Scan()
    {
        var drives = RemovableDriveScanner.Scan();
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
