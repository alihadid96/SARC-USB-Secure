using System.Security.Cryptography;
using SARC.USB.Encryption;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Encryption.Tests;

public static class DeviceHeaderTests
{
    private static DeviceHeader Sample(DeviceHeaderState state = DeviceHeaderState.Ready) => new()
    {
        DeviceId = Guid.Parse("dddddddd-1111-2222-3333-444444444444"),
        KeyVersion = 3,
        CreatedUtc = new DateTimeOffset(2026, 12, 22, 8, 0, 0, TimeSpan.Zero),
        State = state,
        Generation = 41,
    };

    [Test(Covers = "Section 7: header round trip")]
    public static void SerializeAndVerify_RoundTrips()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var raw = Sample().Serialize(dek);
        Assert.Equal(DeviceHeader.Size, raw.Length);
        Assert.Equal(Sample(), DeviceHeader.ParseAndVerify(raw, dek));
    }

    [Test(Covers = "Section 9 step 4: lookup before authentication")]
    public static void Peek_ReturnsIdAndKeyVersionWithoutKey()
    {
        var raw = Sample().Serialize(RandomNumberGenerator.GetBytes(32));
        var hint = DeviceHeader.PeekUnauthenticated(raw);
        Assert.Equal(Sample().DeviceId, hint.DeviceId);
        Assert.Equal(3, hint.KeyVersion);
    }

    [Test(Covers = "Section 7 / AT-14: tampered header detected")]
    public static void EveryByteOfHeader_IsAuthenticated()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var raw = Sample().Serialize(dek);
        for (int i = 8; i < raw.Length; i++)  // magic is checked separately
        {
            var copy = (byte[])raw.Clone();
            copy[i] ^= 0x01;
            Assert.Throws<IntegrityException>(() => DeviceHeader.ParseAndVerify(copy, dek));
        }
    }

    [Test(Covers = "Section 7: wrong key")]
    public static void WrongKey_IsDetected()
    {
        var raw = Sample().Serialize(RandomNumberGenerator.GetBytes(32));
        Assert.Throws<IntegrityException>(() => DeviceHeader.ParseAndVerify(raw, RandomNumberGenerator.GetBytes(32)));
    }

    [Test(Covers = "Section 7 / AT-15: incomplete initialization refused")]
    public static void InitializingDevice_IsRefusedForUse()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var h = DeviceHeader.ParseAndVerify(Sample(DeviceHeaderState.Initializing).Serialize(dek), dek);
        Assert.Throws<IntegrityException>(h.EnsureReadyForUse);
        DeviceHeader.ParseAndVerify(Sample().Serialize(dek), dek).EnsureReadyForUse();
    }

    [Test]
    public static void ForeignOrTruncatedData_IsRejected()
    {
        Assert.Throws<IntegrityException>(() => DeviceHeader.PeekUnauthenticated(new byte[DeviceHeader.Size]));
        var raw = Sample().Serialize(RandomNumberGenerator.GetBytes(32));
        Assert.Throws<IntegrityException>(() => DeviceHeader.PeekUnauthenticated(raw.AsSpan(0, raw.Length - 1)));
    }
}
