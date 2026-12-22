using SARC.USB.Encryption;
using SARC.USB.Ipc;

namespace SARC.USB.Platform.Windows;

/// <summary>
/// Lists USB storage volumes (removable drives, and fixed disks attached over USB) and identifies SARC drives.
/// Never lists the Windows system drive. Used by the service and the client fallback.
/// </summary>
public static class RemovableDriveScanner
{
    public static IReadOnlyList<DriveInfoDto> Scan()
    {
        var systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "";
        var drives = new List<DriveInfoDto>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (string.Equals(d.Name, systemRoot, StringComparison.OrdinalIgnoreCase)) { continue; }
                bool usbFixed = false;
                if (d.DriveType == DriveType.Fixed)
                {
                    usbFixed = OperatingSystem.IsWindows() && UsbVolumes.IsOnUsbBus(d.Name) == true;
                    if (!usbFixed) { continue; }
                }
                else if (d.DriveType != DriveType.Removable) { continue; }
                if (!d.IsReady) { continue; }

                var r = VolumeInspector.Inspect(d.RootDirectory.FullName);
                var status = r.Kind switch
                {
                    VolumeKind.SarcDevice => DriveStatus.SarcEncrypted,
                    VolumeKind.Damaged => DriveStatus.Damaged,
                    _ => DriveStatus.NotEncrypted,
                };
                drives.Add(new DriveInfoDto(d.Name, d.VolumeLabel, d.TotalSize, status, r.DeviceId, r.Problem) { IsUsbFixedDisk = usbFixed });
            }
            catch (IOException) { /* removed while scanning */ }
            catch (UnauthorizedAccessException) { /* not readable */ }
        }
        return drives;
    }
}
