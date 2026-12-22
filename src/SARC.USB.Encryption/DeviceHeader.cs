using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SARC.USB.Encryption;

public enum DeviceHeaderState : byte
{
    /// <summary>Initialization started but not finished. Never mounted for normal use.</summary>
    Initializing = 1,
    Ready = 2,
}

/// <summary>Fields readable before authentication. Only a lookup hint for the server; trust nothing in it.</summary>
public readonly record struct UnauthenticatedDeviceHint(Guid DeviceId, int KeyVersion);

/// <summary>
/// The non-secret device header stored as <c>SARC-USB-SECURE.hdr</c> (EncryptionDesign §3.2).
/// Authenticated with HMAC-SHA256 under a key derived from the DEK, so it can be verified only
/// after the server has released the DEK.
/// </summary>
public sealed record DeviceHeader
{
    private static ReadOnlySpan<byte> Magic => "SARCUSB1"u8;

    /// <summary>magic 8 + version 2 + deviceId 16 + keyVersion 4 + suite 2 + created 8 + state 1 + generation 8.</summary>
    private const int BodySize = 8 + 2 + 16 + 4 + 2 + 8 + 1 + 8;
    private const int MacSize = 32;
    public const int Size = BodySize + MacSize;

    public required Guid DeviceId { get; init; }
    public required int KeyVersion { get; init; }
    public required DateTimeOffset CreatedUtc { get; init; }
    public required DeviceHeaderState State { get; init; }

    /// <summary>Write generation, checked against the server for rollback (EncryptionDesign §3.5).</summary>
    public required long Generation { get; init; }

    public ushort FormatVersion { get; init; } = FormatV1.Version;
    public ushort AlgorithmSuite { get; init; } = FormatV1.AlgorithmSuite;

    public byte[] Serialize(ReadOnlySpan<byte> dek)
    {
        if (DeviceId == Guid.Empty) { throw new InvalidOperationException("DeviceId is required."); }
        if (KeyVersion < 1) { throw new InvalidOperationException("KeyVersion must be positive."); }
        if (Generation < 0) { throw new InvalidOperationException("Generation must not be negative."); }
        if (!Enum.IsDefined(State)) { throw new InvalidOperationException("Unknown state."); }

        var buf = new byte[Size];
        var s = buf.AsSpan();
        Magic.CopyTo(s);
        BinaryPrimitives.WriteUInt16BigEndian(s[8..], FormatVersion);
        DeviceId.TryWriteBytes(s[10..], bigEndian: true, out _);
        BinaryPrimitives.WriteInt32BigEndian(s[26..], KeyVersion);
        BinaryPrimitives.WriteUInt16BigEndian(s[30..], AlgorithmSuite);
        BinaryPrimitives.WriteInt64BigEndian(s[32..], CreatedUtc.UtcTicks);
        s[40] = (byte)State;
        BinaryPrimitives.WriteInt64BigEndian(s[41..], Generation);
        WriteMac(dek, s[..BodySize], s[BodySize..]);
        return buf;
    }

    /// <summary>Reads the DeviceId and key version without verifying anything, to ask the server for the DEK.</summary>
    public static UnauthenticatedDeviceHint PeekUnauthenticated(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != Size || !raw[..8].SequenceEqual(Magic))
        {
            throw new IntegrityException("Not a SARC USB Secure device header.");
        }
        return new UnauthenticatedDeviceHint(new Guid(raw.Slice(10, 16), bigEndian: true), BinaryPrimitives.ReadInt32BigEndian(raw[26..]));
    }

    /// <summary>Verifies the MAC with the released DEK, then parses. Throws <see cref="IntegrityException"/> on any mismatch.</summary>
    public static DeviceHeader ParseAndVerify(ReadOnlySpan<byte> raw, ReadOnlySpan<byte> dek)
    {
        if (raw.Length != Size || !raw[..8].SequenceEqual(Magic))
        {
            throw new IntegrityException("Not a SARC USB Secure device header.");
        }

        Span<byte> expected = stackalloc byte[MacSize];
        WriteMac(dek, raw[..BodySize], expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, raw[BodySize..]))
        {
            // Tampered header or wrong key: the two are deliberately indistinguishable.
            throw new IntegrityException("Device header authentication failed (tampered header or wrong key).");
        }

        var version = BinaryPrimitives.ReadUInt16BigEndian(raw[8..]);
        var suite = BinaryPrimitives.ReadUInt16BigEndian(raw[30..]);
        if (version != FormatV1.Version || suite != FormatV1.AlgorithmSuite)
        {
            throw new IntegrityException($"Unsupported format version {version} / suite {suite}.");
        }
        var state = (DeviceHeaderState)raw[40];
        if (!Enum.IsDefined(state)) { throw new IntegrityException("Unknown device state."); }

        return new DeviceHeader
        {
            FormatVersion = version,
            AlgorithmSuite = suite,
            DeviceId = new Guid(raw.Slice(10, 16), bigEndian: true),
            KeyVersion = BinaryPrimitives.ReadInt32BigEndian(raw[26..]),
            CreatedUtc = new DateTimeOffset(BinaryPrimitives.ReadInt64BigEndian(raw[32..]), TimeSpan.Zero),
            State = state,
            Generation = BinaryPrimitives.ReadInt64BigEndian(raw[41..]),
        };
    }

    /// <summary>Refuses a device whose initialization never completed (section 7, AT-15).</summary>
    public void EnsureReadyForUse()
    {
        if (State != DeviceHeaderState.Ready)
        {
            throw new IntegrityException("This USB was not fully initialized. It must be initialized again.");
        }
    }

    private static void WriteMac(ReadOnlySpan<byte> dek, ReadOnlySpan<byte> body, Span<byte> mac)
    {
        var key = KeyDerivation.DeriveHeaderMacKey(dek);
        try { HMACSHA256.HashData(key, body, mac); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
