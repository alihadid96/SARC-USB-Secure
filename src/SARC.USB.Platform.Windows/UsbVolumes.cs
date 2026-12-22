using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SARC.USB.Platform.Windows;

public enum BlockResult
{
    Blocked = 0,

    /// <summary>Drive letter removed, but the volume could not be locked first (files were open). Open handles were invalidated by dismount.</summary>
    BlockedWithOpenFiles,

    Failed,
}

/// <summary>
/// Windows volume operations used to enforce "SARC drives only". Read-only queries need no rights; blocking needs
/// the service's SYSTEM rights. Status: compiles; <b>not yet run against a physical USB</b>.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class UsbVolumes
{
    private const int BusTypeUsb = 7;
    private const uint IoctlStorageQueryProperty = 0x002D1400;
    private const uint FsctlLockVolume = 0x00090018;
    private const uint FsctlDismountVolume = 0x00090020;
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
    private const uint FileShareRead = 1, FileShareWrite = 2;
    private const uint OpenExisting = 3;

    /// <summary>
    /// True if the volume's disk is attached over USB. Catches USB hard disks and SSDs, which Windows reports as
    /// fixed disks rather than removable drives. Null if it cannot be determined.
    /// </summary>
    public static bool? IsOnUsbBus(string root)
    {
        using var h = OpenVolume(root, 0); // query needs no read/write access
        if (h.IsInvalid) { return null; }
        Span<byte> query = stackalloc byte[12]; // STORAGE_PROPERTY_QUERY { StorageDeviceProperty=0, PropertyStandardQuery=0, AdditionalParameters[1] }
        query.Clear();
        var buffer = new byte[1024];
        unsafe
        {
            fixed (byte* q = query)
            fixed (byte* b = buffer)
            {
                if (!DeviceIoControl(h, IoctlStorageQueryProperty, q, (uint)query.Length, b, (uint)buffer.Length, out var returned, IntPtr.Zero) || returned < 32)
                {
                    return null;
                }
            }
        }
        // STORAGE_DEVICE_DESCRIPTOR: BusType is the DWORD at offset 28.
        return BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(28)) == BusTypeUsb;
    }

    /// <summary>
    /// Removes a non-SARC USB volume from use: lock (best effort), dismount (invalidates open handles), then remove
    /// the drive letter so it disappears from Explorer. The physical data is not touched.
    /// </summary>
    public static BlockResult Block(string root)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        bool locked = false, dismounted = false;
        using (var h = OpenVolume(root, GenericRead | GenericWrite))
        {
            if (!h.IsInvalid)
            {
                unsafe
                {
                    locked = DeviceIoControl(h, FsctlLockVolume, null, 0, null, 0, out _, IntPtr.Zero);
                    dismounted = DeviceIoControl(h, FsctlDismountVolume, null, 0, null, 0, out _, IntPtr.Zero);
                }
            }
        }
        var mountPoint = root.EndsWith('\\') ? root : root + "\\";
        bool letterRemoved = DeleteVolumeMountPoint(mountPoint);
        if (!letterRemoved && !dismounted) { return BlockResult.Failed; }
        return locked ? BlockResult.Blocked : BlockResult.BlockedWithOpenFiles;
    }

    private static SafeFileHandle OpenVolume(string root, uint access)
    {
        var letter = root.TrimEnd('\\', ':');
        return CreateFile($@"\\.\{letter}:", access, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool DeviceIoControl(SafeFileHandle device, uint code, void* inBuf, uint inSize, void* outBuf, uint outSize, out uint returned, IntPtr overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "DeleteVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteVolumeMountPoint(string mountPoint);
}
