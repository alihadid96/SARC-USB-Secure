namespace SARC.USB.Encryption;

public enum VolumeKind
{
    /// <summary>No SARC header: an ordinary (unencrypted) drive.</summary>
    NotSarc = 0,

    /// <summary>A readable SARC header. Nothing in it is verified yet (that needs the DEK from the server).</summary>
    SarcDevice,

    /// <summary>A SARC header file exists but cannot be parsed: damaged or tampered.</summary>
    Damaged,
}

public sealed record VolumeInspection(string RootPath, VolumeKind Kind, Guid? DeviceId, int? KeyVersion, string? Problem);

/// <summary>
/// Looks at the root of a removable volume to see whether it is a SARC USB Secure drive (section 9, steps 3–4).
/// Reads only the small header file and never trusts its contents for decisions.
/// </summary>
public static class VolumeInspector
{
    public const string HeaderFileName = "SARC-USB-SECURE.hdr";

    public static VolumeInspection Inspect(string rootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        var headerPath = Path.Combine(rootPath, HeaderFileName);
        try
        {
            var info = new FileInfo(headerPath);
            if (!info.Exists) { return new(rootPath, VolumeKind.NotSarc, null, null, null); }
            if (info.Length != DeviceHeader.Size)
            {
                // Checked before reading so a huge or truncated file is never loaded.
                return new(rootPath, VolumeKind.Damaged, null, null, $"Header has wrong size ({info.Length} bytes).");
            }

            var raw = File.ReadAllBytes(headerPath);
            var hint = DeviceHeader.PeekUnauthenticated(raw);
            return new(rootPath, VolumeKind.SarcDevice, hint.DeviceId, hint.KeyVersion, null);
        }
        catch (IntegrityException ex)
        {
            return new(rootPath, VolumeKind.Damaged, null, null, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(rootPath, VolumeKind.Damaged, null, null, $"Header could not be read: {ex.Message}");
        }
    }
}
