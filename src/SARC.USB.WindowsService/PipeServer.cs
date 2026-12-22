using System.IO.Pipes;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Options;
using SARC.USB.Ipc;

namespace SARC.USB.WindowsService;

/// <summary>
/// Local named-pipe endpoint for the client (section 5B: "Protect local IPC using Windows security mechanisms").
/// ACL: SYSTEM and Administrators full control; interactively logged-on users read/write; network logons denied.
/// The first instance is created with FirstPipeInstance so another process cannot squat the name before us.
/// Offers status only. There is no command that unlocks a drive or accepts key material.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PipeServer(StatusStore store, IOptions<ServiceSettings> settings, ILogger<PipeServer> log) : BackgroundService
{
    private static readonly string Version =
        typeof(PipeServer).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        bool first = true;
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = CreatePipe(first);
                first = false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Log.PipeCreateFailed(log, ex);
                await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken).ConfigureAwait(false);
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            _ = HandleClientAsync(pipe, stoppingToken);
        }
    }

    private static NamedPipeServerStream CreatePipe(bool firstInstance)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));

        var options = PipeOptions.Asynchronous | (firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(IpcProtocol.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, options, 4096, 4096, security);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        await using (pipe.ConfigureAwait(false))
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            cts.CancelAfter(TimeSpan.FromSeconds(10)); // a client cannot hold an instance open forever
            try
            {
                var request = await IpcProtocol.ReadAsync<IpcRequest>(pipe, cts.Token).ConfigureAwait(false);
                if (request is null) { return; }
                string user = SafeUserName(pipe);

                if (request.Version != IpcProtocol.ProtocolVersion)
                {
                    Log.ClientRejected(log, $"protocol version {request.Version} from {user}");
                    await IpcProtocol.WriteAsync(pipe, Error("Unsupported protocol version."), cts.Token).ConfigureAwait(false);
                    return;
                }

                Log.ClientRequest(log, request.Type, user);
                var response = request.Type switch
                {
                    IpcRequestType.GetStatus => new StatusResponse(IpcProtocol.ProtocolVersion, true, null, Version, store.Readiness, store.Drives,
                        !string.IsNullOrWhiteSpace(settings.Value.ServerUrl))
                    {
                        RecentlyBlocked = store.RecentlyBlocked,
                        UsbEnforcement = settings.Value.ParsedUsbEnforcement.ToString(),
                    },
                    _ => Error("Unknown request."),
                };
                await IpcProtocol.WriteAsync(pipe, response, cts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or System.Text.Json.JsonException or OperationCanceledException or EndOfStreamException)
            {
                Log.ClientRejected(log, ex.GetType().Name);
            }
        }
    }

    private static StatusResponse Error(string message) =>
        new(IpcProtocol.ProtocolVersion, false, message, Version, null, [], false);

    private static string SafeUserName(NamedPipeServerStream pipe)
    {
        try { return pipe.GetImpersonationUserName(); }
        catch (IOException) { return "unknown"; }
    }
}
