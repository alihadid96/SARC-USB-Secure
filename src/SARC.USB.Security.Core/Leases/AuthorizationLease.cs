using System.Buffers.Binary;
using System.Text;
using SARC.USB.Security.Core.Authorization;

namespace SARC.USB.Security.Core.Leases;

/// <summary>Client → server request for a new or renewed lease (sent on every heartbeat).</summary>
public sealed record LeaseRequest
{
    public const int NonceLength = 32;

    public required Guid SessionId { get; init; }
    public required Guid DeviceId { get; init; }

    /// <summary>Key version from the device's authenticated metadata.</summary>
    public required int PresentedKeyVersion { get; init; }

    /// <summary>Fresh random value. The server echoes it in the lease, proving the lease answers this request.</summary>
    public required byte[] ClientNonce { get; init; }

    /// <summary>Strictly increasing per session. The server refuses any value it has already seen.</summary>
    public required ulong RequestSequence { get; init; }
}

/// <summary>
/// Short-lived authorization issued by the server (requirement 22). It carries a validity
/// <em>duration</em> rather than an absolute expiry time that the client would compare with its
/// own wall clock; the client counts that duration on its monotonic clock from the moment it
/// sent the request, which can only make the lease end earlier than the server intended.
/// </summary>
public sealed record AuthorizationLease
{
    public const byte FormatVersion = 1;

    public required Guid LeaseId { get; init; }
    public required Guid SessionId { get; init; }
    public required Guid DeviceId { get; init; }
    public required Guid ComputerId { get; init; }
    public required Guid UserId { get; init; }
    public required AccessRights Rights { get; init; }
    public required int KeyVersion { get; init; }
    public required byte[] ClientNonce { get; init; }

    /// <summary>Strictly increasing per session; the client rejects any lease not newer than the last one.</summary>
    public required ulong LeaseSequence { get; init; }

    public required TimeSpan Validity { get; init; }

    /// <summary>Server clock at issue time. For audit only; the client does not use it for expiry.</summary>
    public required DateTimeOffset IssuedAtUtc { get; init; }

    /// <summary>Identifies the server signing key (supports key rotation).</summary>
    public required string SigningKeyId { get; init; }

    private static readonly byte[] DomainSeparator = Encoding.ASCII.GetBytes("SARC-SECUREUSB-LEASE\0");

    /// <summary>
    /// Deterministic encoding of every field. This exact byte sequence is what gets signed,
    /// so no field can be altered or dropped without breaking the signature.
    /// </summary>
    public byte[] ToSignedBytes()
    {
        if (ClientNonce is not { Length: LeaseRequest.NonceLength })
        {
            throw new InvalidOperationException("ClientNonce must be 32 bytes.");
        }
        var keyId = Encoding.UTF8.GetBytes(SigningKeyId ?? string.Empty);

        using var ms = new MemoryStream();
        ms.Write(DomainSeparator);
        ms.WriteByte(FormatVersion);
        Span<byte> buf = stackalloc byte[16];
        WriteGuid(ms, LeaseId, buf);
        WriteGuid(ms, SessionId, buf);
        WriteGuid(ms, DeviceId, buf);
        WriteGuid(ms, ComputerId, buf);
        WriteGuid(ms, UserId, buf);
        BinaryPrimitives.WriteInt32LittleEndian(buf, (int)Rights); ms.Write(buf[..4]);
        BinaryPrimitives.WriteInt32LittleEndian(buf, KeyVersion); ms.Write(buf[..4]);
        ms.Write(ClientNonce);
        BinaryPrimitives.WriteUInt64LittleEndian(buf, LeaseSequence); ms.Write(buf[..8]);
        BinaryPrimitives.WriteInt64LittleEndian(buf, Validity.Ticks); ms.Write(buf[..8]);
        BinaryPrimitives.WriteInt64LittleEndian(buf, IssuedAtUtc.UtcTicks); ms.Write(buf[..8]);
        BinaryPrimitives.WriteInt32LittleEndian(buf, keyId.Length); ms.Write(buf[..4]);
        ms.Write(keyId);
        return ms.ToArray();
    }

    private static void WriteGuid(Stream s, Guid g, Span<byte> buf)
    {
        if (!g.TryWriteBytes(buf)) { throw new InvalidOperationException("GUID encoding failed."); }
        s.Write(buf[..16]);
    }
}

/// <summary>A lease plus the server's signature over <see cref="AuthorizationLease.ToSignedBytes"/>.</summary>
public sealed record SignedLease(AuthorizationLease Lease, byte[] Signature);
