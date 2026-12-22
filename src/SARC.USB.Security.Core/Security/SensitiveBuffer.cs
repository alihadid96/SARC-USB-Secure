using System.Security.Cryptography;

namespace SARC.USB.Security.Core.Security;

/// <summary>
/// Holds key material in a pinned array (so the GC cannot leave copies behind when compacting)
/// and overwrites it on dispose (requirement 22: no persistent plaintext key caching).
///
/// Limits, also listed in SECURITY.md:
/// - Pinning does not stop Windows paging the memory to pagefile.sys; VirtualLock and
///   pagefile/hibernation policy are handled in the Windows service layer (planned).
/// - A process with debug rights or kernel access can still read it while the session is live.
/// - Copies made by callers (e.g. passing a span into a crypto API that copies) are outside its control.
/// </summary>
public sealed class SensitiveBuffer : IDisposable
{
    private readonly byte[] _data;
    private bool _disposed;

    public SensitiveBuffer(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        _data = GC.AllocateArray<byte>(length, pinned: true);
    }

    /// <summary>Copies <paramref name="source"/> in and zeroes the source span.</summary>
    public static SensitiveBuffer TakeOwnership(Span<byte> source)
    {
        var buffer = new SensitiveBuffer(source.Length);
        source.CopyTo(buffer._data);
        CryptographicOperations.ZeroMemory(source);
        return buffer;
    }

    public int Length => _data.Length;

    public bool IsDisposed => _disposed;

    public ReadOnlySpan<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _data;
        }
    }

    public void Dispose()
    {
        if (_disposed) { return; }
        CryptographicOperations.ZeroMemory(_data);
        _disposed = true;
    }

    /// <summary>For tests: true when every byte is zero.</summary>
    internal bool IsAllZero() => _data.All(b => b == 0);
}
