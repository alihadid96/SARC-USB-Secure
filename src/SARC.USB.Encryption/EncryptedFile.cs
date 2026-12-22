using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SARC.USB.Encryption;

/// <summary>
/// One plaintext file stored as authenticated, chunked AES-256-GCM ciphertext (EncryptionDesign §3.3).
///
/// Layout: <c>header(38) || chunk_0 || … || chunk_{n-1}</c>, each chunk <c>nonce(12) || ciphertext || tag(16)</c>,
/// with at most 64 KiB of plaintext per chunk. AAD of chunk i =
/// <c>"SARC-USB/v1/chunk" || fileId || uint64_be(i) || isFinal</c>.
///
/// Guarantees (each covered by a test):
/// - modified bytes, swapped or reordered chunks, chunks moved from another file, a wrong key → <see cref="IntegrityException"/>;
/// - truncation at or inside a chunk, or appended data → <see cref="IntegrityException"/> on open;
/// - every file has at least one (possibly empty) final chunk, so truncating to nothing is also detected;
/// - each write of a chunk uses a fresh random nonce, under a per-file key.
///
/// Not detected by v1 (documented residual risk): replacing a chunk with an older valid version of the same chunk.
/// Not thread-safe; the filesystem layer serializes access per file.
/// </summary>
public sealed class EncryptedFile : IDisposable
{
    private readonly Stream _stream;
    private readonly byte[] _fileId;
    private readonly AesGcm _aes;
    private long _length;
    private bool _disposed;

    private EncryptedFile(Stream stream, byte[] fileId, ReadOnlySpan<byte> dek, long length)
    {
        _stream = stream;
        _fileId = fileId;
        var key = KeyDerivation.DeriveFileContentKey(dek, fileId);
        try { _aes = new AesGcm(key, FormatV1.TagSize); }
        finally { CryptographicOperations.ZeroMemory(key); }
        _length = length;
    }

    /// <summary>Plaintext length in bytes.</summary>
    public long Length => _length;

    /// <summary>Random, non-secret file identifier stored in the header.</summary>
    public ReadOnlySpan<byte> FileId => _fileId;

    /// <summary>Creates a new, empty encrypted file in <paramref name="stream"/> (which must be empty, seekable and writable).</summary>
    public static EncryptedFile Create(Stream stream, ReadOnlySpan<byte> dek)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek || !stream.CanWrite || !stream.CanRead) { throw new ArgumentException("Stream must be readable, writable and seekable.", nameof(stream)); }
        if (stream.Length != 0) { throw new ArgumentException("Stream must be empty.", nameof(stream)); }

        var fileId = RandomNumberGenerator.GetBytes(FormatV1.FileIdSize);
        Span<byte> header = stackalloc byte[FormatV1.FileHeaderSize];
        FormatV1.FileMagic.CopyTo(header);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], FormatV1.Version);
        fileId.CopyTo(header[6..]);
        stream.Position = 0;
        stream.Write(header);

        var file = new EncryptedFile(stream, fileId, dek, 0);
        file.WriteChunk(0, ReadOnlySpan<byte>.Empty, isFinal: true); // empty final chunk
        stream.Flush();
        return file;
    }

    /// <summary>
    /// Opens an existing encrypted file and verifies its structure and final chunk, which detects truncation
    /// and appended data immediately. Other chunks are verified when read (or by <see cref="VerifyAll"/>).
    /// </summary>
    public static EncryptedFile Open(Stream stream, ReadOnlySpan<byte> dek)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek || !stream.CanRead) { throw new ArgumentException("Stream must be readable and seekable.", nameof(stream)); }

        Span<byte> header = stackalloc byte[FormatV1.FileHeaderSize];
        stream.Position = 0;
        if (stream.Length < FormatV1.FileHeaderSize || stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false) != header.Length)
        {
            throw new IntegrityException("Encrypted file is truncated (no header).");
        }
        if (!header[..4].SequenceEqual(FormatV1.FileMagic)) { throw new IntegrityException("Not a SARC USB Secure encrypted file."); }
        var version = BinaryPrimitives.ReadUInt16BigEndian(header[4..]);
        if (version != FormatV1.Version) { throw new IntegrityException($"Unsupported file format version {version}."); }

        long body = stream.Length - FormatV1.FileHeaderSize;
        if (body < FormatV1.ChunkOverhead) { throw new IntegrityException("Encrypted file is truncated (no chunk)."); }
        long chunks = (body + FormatV1.ChunkCiphertextSize - 1) / FormatV1.ChunkCiphertextSize;
        long lastSize = body - (chunks - 1) * FormatV1.ChunkCiphertextSize;
        if (lastSize < FormatV1.ChunkOverhead || (chunks > 1 && lastSize == FormatV1.ChunkOverhead))
        {
            // A trailing fragment smaller than a nonce+tag, or an empty non-sole last chunk, never comes from the writer.
            throw new IntegrityException("Encrypted file has an invalid length (truncated or appended data).");
        }
        long length = (chunks - 1) * FormatV1.ChunkPlaintextSize + (lastSize - FormatV1.ChunkOverhead);

        var file = new EncryptedFile(stream, header[6..].ToArray(), dek, length);
        try
        {
            var last = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkPlaintextSize);
            try { file.ReadChunk(chunks - 1, last); }
            finally { ArrayPool<byte>.Shared.Return(last, clearArray: true); }
            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    /// <summary>Reads plaintext at <paramref name="position"/>. Returns the number of bytes read (0 at end of file).</summary>
    public int Read(long position, Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(position);
        if (position >= _length || buffer.IsEmpty) { return 0; }

        int total = (int)Math.Min(buffer.Length, _length - position);
        var plain = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkPlaintextSize);
        try
        {
            int done = 0;
            while (done < total)
            {
                long pos = position + done;
                long chunk = pos / FormatV1.ChunkPlaintextSize;
                int offset = (int)(pos % FormatV1.ChunkPlaintextSize);
                int got = ReadChunk(chunk, plain);
                int take = Math.Min(got - offset, total - done);
                plain.AsSpan(offset, take).CopyTo(buffer[done..]);
                done += take;
            }
            return total;
        }
        finally { ArrayPool<byte>.Shared.Return(plain, clearArray: true); }
    }

    /// <summary>
    /// Writes plaintext at <paramref name="position"/>. Writing past the end extends the file with zeros.
    /// Only affected chunks are re-encrypted, each with a fresh nonce; the old final chunk is re-encrypted
    /// as non-final when the file grows into a new chunk.
    /// </summary>
    public void Write(long position, ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(position);
        if (data.IsEmpty && position <= _length) { return; }

        long oldLength = _length;
        long newLength = Math.Max(oldLength, position + data.Length);
        long oldCount = ChunkCount(oldLength);
        long newCount = ChunkCount(newLength);

        long first = Math.Min(position, oldLength) / FormatV1.ChunkPlaintextSize; // includes any zero-filled gap
        if (newCount > oldCount) { first = Math.Min(first, oldCount - 1); }
        long last = newCount > oldCount || position + data.Length > oldLength
            ? newCount - 1
            : (position + data.Length - 1) / FormatV1.ChunkPlaintextSize;

        var plain = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkPlaintextSize);
        try
        {
            for (long i = first; i <= last; i++)
            {
                int newLen = ChunkPlaintextLength(i, newLength);
                var chunk = plain.AsSpan(0, newLen);
                chunk.Clear();
                if (i < oldCount)
                {
                    int oldLen = ReadChunkWithLayout(i, plain, oldLength);
                    if (oldLen < newLen) { plain.AsSpan(oldLen, newLen - oldLen).Clear(); }
                }

                long chunkStart = i * FormatV1.ChunkPlaintextSize;
                long from = Math.Max(position, chunkStart);
                long to = Math.Min(position + data.Length, chunkStart + newLen);
                if (to > from)
                {
                    data.Slice((int)(from - position), (int)(to - from)).CopyTo(chunk[(int)(from - chunkStart)..]);
                }
                WriteChunk(i, chunk, isFinal: i == newCount - 1);
            }
        }
        finally { ArrayPool<byte>.Shared.Return(plain, clearArray: true); }

        _length = newLength;
        _stream.Flush();
    }

    /// <summary>Truncates or extends (with zeros) the plaintext to <paramref name="newLength"/>.</summary>
    public void SetLength(long newLength)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(newLength);
        if (newLength == _length) { return; }
        if (newLength > _length)
        {
            var zeros = new byte[FormatV1.ChunkPlaintextSize];
            while (_length < newLength)
            {
                Write(_length, zeros.AsSpan(0, (int)Math.Min(zeros.Length, newLength - _length)));
            }
            return;
        }

        long newCount = ChunkCount(newLength);
        int lastLen = ChunkPlaintextLength(newCount - 1, newLength);
        var plain = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkPlaintextSize);
        try
        {
            ReadChunkWithLayout(newCount - 1, plain, _length);
            WriteChunk(newCount - 1, plain.AsSpan(0, lastLen), isFinal: true);
        }
        finally { ArrayPool<byte>.Shared.Return(plain, clearArray: true); }

        _stream.SetLength(FormatV1.FileHeaderSize + (newCount - 1) * FormatV1.ChunkCiphertextSize + FormatV1.ChunkOverhead + lastLen);
        _length = newLength;
        _stream.Flush();
    }

    /// <summary>Authenticates every chunk. Use after copying, before reporting an initialization as complete.</summary>
    public void VerifyAll()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var plain = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkPlaintextSize);
        try
        {
            for (long i = 0, n = ChunkCount(_length); i < n; i++) { ReadChunk(i, plain); }
        }
        finally { ArrayPool<byte>.Shared.Return(plain, clearArray: true); }
    }

    public void Dispose()
    {
        if (_disposed) { return; }
        _aes.Dispose();
        _disposed = true;
    }

    internal static long ChunkCount(long length) =>
        Math.Max(1, (length + FormatV1.ChunkPlaintextSize - 1) / FormatV1.ChunkPlaintextSize);

    internal static int ChunkPlaintextLength(long index, long length)
    {
        long count = ChunkCount(length);
        return index < count - 1 ? FormatV1.ChunkPlaintextSize : (int)(length - (count - 1) * FormatV1.ChunkPlaintextSize);
    }

    private int ReadChunk(long index, byte[] plain) => ReadChunkWithLayout(index, plain, _length);

    private int ReadChunkWithLayout(long index, byte[] plain, long length)
    {
        long count = ChunkCount(length);
        int plainLen = ChunkPlaintextLength(index, length);
        int cipherLen = plainLen + FormatV1.ChunkOverhead;
        var buf = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkCiphertextSize);
        try
        {
            _stream.Position = ChunkOffset(index);
            if (_stream.ReadAtLeast(buf.AsSpan(0, cipherLen), cipherLen, throwOnEndOfStream: false) != cipherLen)
            {
                throw new IntegrityException($"Chunk {index} is truncated.");
            }
            Span<byte> aad = stackalloc byte[AadSize];
            BuildAad(aad, index, isFinal: index == count - 1);
            try
            {
                _aes.Decrypt(
                    buf.AsSpan(0, FormatV1.NonceSize),
                    buf.AsSpan(FormatV1.NonceSize, plainLen),
                    buf.AsSpan(FormatV1.NonceSize + plainLen, FormatV1.TagSize),
                    plain.AsSpan(0, plainLen),
                    aad);
            }
            catch (AuthenticationTagMismatchException ex)
            {
                CryptographicOperations.ZeroMemory(plain.AsSpan(0, plainLen));
                throw new IntegrityException($"Chunk {index} failed authentication (modified, moved, truncated or wrong key).", ex);
            }
            return plainLen;
        }
        finally { ArrayPool<byte>.Shared.Return(buf); }
    }

    private void WriteChunk(long index, ReadOnlySpan<byte> plain, bool isFinal)
    {
        int cipherLen = plain.Length + FormatV1.ChunkOverhead;
        var buf = ArrayPool<byte>.Shared.Rent(FormatV1.ChunkCiphertextSize);
        try
        {
            var nonce = buf.AsSpan(0, FormatV1.NonceSize);
            RandomNumberGenerator.Fill(nonce);
            Span<byte> aad = stackalloc byte[AadSize];
            BuildAad(aad, index, isFinal);
            _aes.Encrypt(nonce, plain, buf.AsSpan(FormatV1.NonceSize, plain.Length), buf.AsSpan(FormatV1.NonceSize + plain.Length, FormatV1.TagSize), aad);
            _stream.Position = ChunkOffset(index);
            _stream.Write(buf, 0, cipherLen);
        }
        finally { ArrayPool<byte>.Shared.Return(buf); }
    }

    private static long ChunkOffset(long index) => FormatV1.FileHeaderSize + index * FormatV1.ChunkCiphertextSize;

    private static int AadSize => FormatV1.ChunkAadLabel.Length + FormatV1.FileIdSize + 8 + 1;

    private void BuildAad(Span<byte> aad, long index, bool isFinal)
    {
        FormatV1.ChunkAadLabel.CopyTo(aad);
        int p = FormatV1.ChunkAadLabel.Length;
        _fileId.CopyTo(aad[p..]);
        p += FormatV1.FileIdSize;
        BinaryPrimitives.WriteUInt64BigEndian(aad[p..], (ulong)index);
        aad[p + 8] = isFinal ? (byte)1 : (byte)0;
    }
}
