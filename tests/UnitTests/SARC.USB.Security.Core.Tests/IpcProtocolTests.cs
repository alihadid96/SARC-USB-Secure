using System.Buffers.Binary;
using SARC.USB.Ipc;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Security.Core.Tests;

public static class IpcProtocolTests
{
    [Test(Covers = "Section 5B: client/service protocol round trip")]
    public static async Task StatusResponse_RoundTrips()
    {
        var report = ReadinessEvaluator.Evaluate(new PlatformFacts { DomainJoined = false }, new ReadinessOptions(), DateTimeOffset.UtcNow);
        var sent = new StatusResponse(1, true, null, "0.4.0", report,
            [new DriveInfoDto("E:\\", "USB", 16_000_000_000, DriveStatus.SarcEncrypted, Guid.NewGuid(), null)], false);
        var ms = new MemoryStream();
        await IpcProtocol.WriteAsync(ms, sent);
        ms.Position = 0;
        var got = Assert.NotNull(await IpcProtocol.ReadAsync<StatusResponse>(ms));
        Assert.Equal(sent.Drives[0], got.Drives[0]);
        Assert.Equal(report.Checks.Count, got.Readiness!.Checks.Count);
        Assert.Equal(report.Checks[0], got.Readiness.Checks[0]);
        Assert.Null(await IpcProtocol.ReadAsync<StatusResponse>(ms), "Clean end of stream must return null.");
    }

    [Test(Covers = "Section 5B: oversized message refused")]
    public static async Task OversizedLength_IsRejectedWithoutAllocating()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, int.MaxValue);
        await ExpectInvalid(new MemoryStream(header));
        BinaryPrimitives.WriteInt32LittleEndian(header, -5);
        await ExpectInvalid(new MemoryStream(header));
    }

    [Test]
    public static async Task TruncatedMessage_IsRejected()
    {
        var ms = new MemoryStream();
        await IpcProtocol.WriteAsync(ms, new IpcRequest(1, IpcRequestType.GetStatus));
        var cut = new MemoryStream(ms.ToArray()[..^3]);
        try { await IpcProtocol.ReadAsync<IpcRequest>(cut); }
        catch (EndOfStreamException) { return; }
        throw new AssertionException("Expected EndOfStreamException.");
    }

    [Test(Covers = "Section 5B: unknown request types refused")]
    public static async Task UnknownRequestType_FailsToParse()
    {
        var json = System.Text.Encoding.UTF8.GetBytes("{\"version\":1,\"type\":\"UnlockWithKey\"}");
        var ms = new MemoryStream();
        var len = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, json.Length);
        ms.Write(len); ms.Write(json); ms.Position = 0;
        try { await IpcProtocol.ReadAsync<IpcRequest>(ms); }
        catch (System.Text.Json.JsonException) { return; }
        throw new AssertionException("Unknown request type must not parse.");
    }

    private static async Task ExpectInvalid(Stream s)
    {
        try { await IpcProtocol.ReadAsync<IpcRequest>(s); }
        catch (InvalidDataException) { return; }
        throw new AssertionException("Expected InvalidDataException.");
    }
}
