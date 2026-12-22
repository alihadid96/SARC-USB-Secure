using System.IO;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using SARC.USB.Ipc;
using SARC.USB.Platform.Windows;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Client.Services;

/// <summary>
/// Gets status from the Windows Service. If the service is not running, falls back to a local, read-only check
/// so the employee or IT can still see what is wrong. The fallback never unlocks anything.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class StatusSource
{
    public static async Task<(bool FromService, StatusResponse Status)> GetAsync(CancellationToken ct)
    {
        try
        {
            var pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await using (pipe.ConfigureAwait(false))
            {
                await pipe.ConnectAsync(1500, ct).ConfigureAwait(false);
                await IpcProtocol.WriteAsync(pipe, new IpcRequest(IpcProtocol.ProtocolVersion, IpcRequestType.GetStatus), ct).ConfigureAwait(false);
                var response = await IpcProtocol.ReadAsync<StatusResponse>(pipe, ct).ConfigureAwait(false);
                if (response is { Ok: true }) { return (true, response); }
            }
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            // Service missing or unreachable: use the local check below.
        }
        return (false, await Task.Run(LocalStatus, ct).ConfigureAwait(false));
    }

    private static StatusResponse LocalStatus()
    {
        var probe = new WindowsReadinessProbe(new CertificateTemplateOptions { MachineAuthTemplateOid = "", KeyReleaseTemplateOid = "" });
        var report = ReadinessEvaluator.Evaluate(probe.Collect(), new ReadinessOptions(), DateTimeOffset.UtcNow);
        return new StatusResponse(IpcProtocol.ProtocolVersion, true, null, "local", report, RemovableDriveScanner.Scan(), false);
    }
}
