using System.Security.Cryptography;
using SARC.USB.Encryption;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Encryption.Tests;

public static class VolumeInspectorTests
{
    private static string TempRoot()
    {
        var d = Path.Combine(Path.GetTempPath(), $"sarcvol-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    [Test(Covers = "Section 9 step 3: ordinary drive")]
    public static void DriveWithoutHeader_IsNotSarc()
    {
        var root = TempRoot();
        try { Assert.Equal(VolumeKind.NotSarc, VolumeInspector.Inspect(root).Kind); }
        finally { Directory.Delete(root, true); }
    }

    [Test(Covers = "Section 9 steps 3-4: SARC drive identified")]
    public static void DriveWithHeader_IsSarcWithDeviceId()
    {
        var root = TempRoot();
        try
        {
            var id = Guid.NewGuid();
            var header = new DeviceHeader { DeviceId = id, KeyVersion = 2, CreatedUtc = DateTimeOffset.UtcNow, State = DeviceHeaderState.Ready, Generation = 0 };
            File.WriteAllBytes(Path.Combine(root, VolumeInspector.HeaderFileName), header.Serialize(RandomNumberGenerator.GetBytes(32)));
            var r = VolumeInspector.Inspect(root);
            Assert.Equal(VolumeKind.SarcDevice, r.Kind);
            Assert.Equal(id, r.DeviceId);
            Assert.Equal(2, r.KeyVersion);
        }
        finally { Directory.Delete(root, true); }
    }

    [Test(Covers = "Section 7: tampered/damaged header reported, oversized file not read")]
    public static void WrongSizeOrGarbageHeader_IsDamaged()
    {
        var root = TempRoot();
        try
        {
            var path = Path.Combine(root, VolumeInspector.HeaderFileName);
            File.WriteAllBytes(path, new byte[10_000]);
            Assert.Equal(VolumeKind.Damaged, VolumeInspector.Inspect(root).Kind);
            File.WriteAllBytes(path, new byte[DeviceHeader.Size]);
            Assert.Equal(VolumeKind.Damaged, VolumeInspector.Inspect(root).Kind);
        }
        finally { Directory.Delete(root, true); }
    }
}
