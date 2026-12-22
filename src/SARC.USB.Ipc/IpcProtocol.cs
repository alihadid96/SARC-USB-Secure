using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Ipc;

/// <summary>
/// Local client ↔ service protocol. Each message is a 4-byte little-endian length followed by UTF-8 JSON.
/// Security rules (section 5B): the pipe ACL decides who may connect; messages are size-limited; unknown
/// request types are refused; there is deliberately <b>no</b> request that carries a key or unlocks without the server.
/// </summary>
public static class IpcProtocol
{
    public const string PipeName = "SARC.USB.Secure.v1";
    public const int ProtocolVersion = 1;

    /// <summary>Largest accepted message. Anything bigger is treated as an attack and the connection is closed.</summary>
    public const int MaxMessageBytes = 256 * 1024;

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = false,
    };

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var body = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        if (body.Length > MaxMessageBytes) { throw new InvalidDataException("Message too large."); }
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Reads one message. Returns null at a clean end of stream.</summary>
    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct = default) where T : class
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        int got = await stream.ReadAtLeastAsync(header, 4, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        if (got == 0) { return null; }
        if (got < 4) { throw new InvalidDataException("Truncated message header."); }
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes) { throw new InvalidDataException($"Invalid message length {length}."); }
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(body, Json) ?? throw new InvalidDataException("Empty message.");
    }
}

public enum IpcRequestType
{
    GetStatus = 1,
}

public sealed record IpcRequest(int Version, IpcRequestType Type);

public enum DriveStatus
{
    NotEncrypted = 0,
    SarcEncrypted,
    Damaged,

    /// <summary>Not a SARC drive; the service removed it from the system (SARC-only mode).</summary>
    Blocked,
}

public sealed record DriveInfoDto(string Root, string? Label, long TotalBytes, DriveStatus Status, Guid? DeviceId, string? Problem)
{
    /// <summary>True for USB hard disks and SSDs that Windows reports as fixed disks.</summary>
    public bool IsUsbFixedDisk { get; init; }

    /// <summary>When the service blocked this drive (UTC), for <see cref="DriveStatus.Blocked"/>.</summary>
    public DateTimeOffset? BlockedUtc { get; init; }
}

public sealed record StatusResponse(
    int Version,
    bool Ok,
    string? Error,
    string ServiceVersion,
    ReadinessReport? Readiness,
    IReadOnlyList<DriveInfoDto> Drives,
    bool CentralServerConfigured)
{
    /// <summary>Drives blocked in the last few minutes, newest first.</summary>
    public IReadOnlyList<DriveInfoDto> RecentlyBlocked { get; init; } = [];

    public string UsbEnforcement { get; init; } = "SarcOnly";
}
