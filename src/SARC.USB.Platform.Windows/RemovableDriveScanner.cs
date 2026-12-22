using SARC.USB.Encryption;
using SARC.USB.Ipc;

namespace SARC.USB.Platform.Windows;

/// <summary>Lists removable drives and identifies SARC drives. Used by both the service and the client fallback.</summary>
public static class RemovableDriveScanner
{
    public static IReadOnlyList<DriveInfoDto> Scan()
    {
        var drives = new List<DriveInfoDto>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType != DriveType.Removable || !d.IsReady) { continue; }
                var r = VolumeInspector.Inspect(d.RootDirectory.FullName);
                var status = r.Kind switch
                {
                    VolumeKind.SarcDevice => DriveStatus.SarcEncrypted,
                    VolumeKind.Damaged => DriveStatus.Damaged,
                    _ => DriveStatus.NotEncrypted,
                };
                drives.Add(new DriveInfoDto(d.Name, d.VolumeLabel, d.TotalSize, status, r.DeviceId, r.Problem));
            }
            catch (IOException) { /* removed while scanning */ }
            catch (UnauthorizedAccessException) { /* not readable */ }
        }
        return drives;
    }
}
