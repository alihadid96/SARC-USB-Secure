using System.Security.Cryptography;
using System.Text;

namespace SARC.USB.Encryption;

/// <summary>Constants of on-USB format v1. Changing any of them requires a new format version.</summary>
public static class FormatV1
{
    public const ushort Version = 1;

    /// <summary>Algorithm suite 1: AES-256-GCM, HKDF-SHA256, HMAC-SHA256 header, 64 KiB chunks.</summary>
    public const ushort AlgorithmSuite = 1;

    public const int KeySize = 32;
    public const int FileIdSize = 32;
    public const int ChunkPlaintextSize = 64 * 1024;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int ChunkOverhead = NonceSize + TagSize;
    public const int ChunkCiphertextSize = ChunkPlaintextSize + ChunkOverhead;

    internal static ReadOnlySpan<byte> FileMagic => "SUF1"u8;

    /// <summary>File header: magic (4) + version (2) + fileId (32).</summary>
    public const int FileHeaderSize = 4 + 2 + FileIdSize;

    internal static readonly byte[] InfoContent = Encoding.ASCII.GetBytes("SARC-USB/v1/content");
    internal static readonly byte[] InfoHeader = Encoding.ASCII.GetBytes("SARC-USB/v1/header");
    internal static readonly byte[] ChunkAadLabel = Encoding.ASCII.GetBytes("SARC-USB/v1/chunk");
}

/// <summary>
/// Thrown when encrypted data, a header or metadata fails authentication: modified data, truncation,
/// reordering, a wrong key, or an incomplete write. The data must not be used.
/// </summary>
public sealed class IntegrityException : CryptographicException
{
    public IntegrityException() { }
    public IntegrityException(string message) : base(message) { }
    public IntegrityException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>Key derivation from the device DEK (EncryptionDesign §3.1). Every derived key is separated by purpose.</summary>
public static class KeyDerivation
{
    public static byte[] DeriveFileContentKey(ReadOnlySpan<byte> dek, ReadOnlySpan<byte> fileId)
    {
        CheckDek(dek);
        if (fileId.Length != FormatV1.FileIdSize) { throw new ArgumentException("File ID must be 32 bytes.", nameof(fileId)); }
        var key = new byte[FormatV1.KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, dek, key, fileId, FormatV1.InfoContent);
        return key;
    }

    public static byte[] DeriveHeaderMacKey(ReadOnlySpan<byte> dek)
    {
        CheckDek(dek);
        var key = new byte[FormatV1.KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, dek, key, ReadOnlySpan<byte>.Empty, FormatV1.InfoHeader);
        return key;
    }

    private static void CheckDek(ReadOnlySpan<byte> dek)
    {
        if (dek.Length != FormatV1.KeySize) { throw new ArgumentException("The DEK must be 256 bits.", nameof(dek)); }
    }
}
