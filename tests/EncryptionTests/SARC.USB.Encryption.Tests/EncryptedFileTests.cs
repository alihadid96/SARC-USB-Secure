using System.Diagnostics;
using System.Security.Cryptography;
using SARC.USB.Encryption;
using SARC.USB.Security.Core.Tests;

namespace SARC.USB.Encryption.Tests;

public static class EncryptedFileTests
{
    private const int C = FormatV1.ChunkPlaintextSize;

    private static byte[] Dek() => RandomNumberGenerator.GetBytes(32);

    private static (MemoryStream Store, byte[] Plain) Encrypt(byte[] dek, int size)
    {
        var plain = RandomNumberGenerator.GetBytes(size);
        var ms = new MemoryStream();
        using (var f = EncryptedFile.Create(ms, dek)) { f.Write(0, plain); }
        return (ms, plain);
    }

    private static byte[] DecryptAll(MemoryStream ms, byte[] dek)
    {
        using var f = EncryptedFile.Open(ms, dek);
        var buf = new byte[f.Length];
        Assert.Equal((int)f.Length, f.Read(0, buf));
        return buf;
    }

    private static void ExpectIntegrityFailure(MemoryStream ms, byte[] dek)
    {
        try
        {
            using var f = EncryptedFile.Open(ms, dek);
            f.VerifyAll();
        }
        catch (IntegrityException) { return; }
        throw new AssertionException("Expected an IntegrityException.");
    }

    private static MemoryStream Copy(MemoryStream ms)
    {
        var copy = new MemoryStream();
        copy.Write(ms.ToArray());
        return copy;
    }

    [Test(Covers = "PoC: real encryption and decryption")]
    public static void RoundTrip_VariousSizes()
    {
        var dek = Dek();
        foreach (var size in new[] { 0, 1, 15, C - 1, C, C + 1, 3 * C, 3 * C + 777, 1_000_000 })
        {
            var (ms, plain) = Encrypt(dek, size);
            Assert.True(plain.AsSpan().SequenceEqual(DecryptAll(ms, dek)), $"Round trip failed for {size} bytes.");
            long chunks = Math.Max(1, (size + C - 1) / C);
            Assert.Equal(FormatV1.FileHeaderSize + chunks * FormatV1.ChunkOverhead + size, ms.Length, $"Unexpected ciphertext size for {size}.");
        }
    }

    [Test(Covers = "Section 7: ciphertext does not contain plaintext")]
    public static void Ciphertext_DoesNotContainPlaintext()
    {
        var dek = Dek();
        var plain = new byte[4 * C];
        Array.Fill(plain, (byte)'A');
        var ms = new MemoryStream();
        using (var f = EncryptedFile.Create(ms, dek)) { f.Write(0, plain); }
        var cipher = ms.ToArray();
        Assert.True(cipher.AsSpan().IndexOf(new byte[64].Select(_ => (byte)'A').ToArray()) < 0, "Plaintext pattern found in ciphertext.");
    }

    [Test(Covers = "Section 7: random access")]
    public static void RandomAccessReadsAndWrites_MatchReferenceModel()
    {
        var dek = Dek();
        var rng = new Random(12345);
        var reference = new List<byte>();
        var ms = new MemoryStream();
        using (var f = EncryptedFile.Create(ms, dek))
        {
            for (int op = 0; op < 200; op++)
            {
                int kind = rng.Next(3);
                if (kind == 0 || reference.Count == 0)
                {
                    long pos = rng.Next(0, reference.Count + 2 * C);
                    var data = new byte[rng.Next(0, 2 * C + 5)];
                    rng.NextBytes(data);
                    f.Write(pos, data);
                    while (reference.Count < pos + data.Length) { reference.Add(0); }
                    for (int i = 0; i < data.Length; i++) { reference[(int)pos + i] = data[i]; }
                }
                else if (kind == 1)
                {
                    long newLen = rng.Next(0, reference.Count + C);
                    f.SetLength(newLen);
                    if (newLen < reference.Count) { reference.RemoveRange((int)newLen, reference.Count - (int)newLen); }
                    while (reference.Count < newLen) { reference.Add(0); }
                }
                else
                {
                    int pos = rng.Next(0, reference.Count);
                    var buf = new byte[rng.Next(1, 3 * C)];
                    int n = f.Read(pos, buf);
                    Assert.Equal(Math.Min(buf.Length, reference.Count - pos), n);
                    Assert.True(buf.AsSpan(0, n).SequenceEqual(reference.GetRange(pos, n).ToArray()), $"Read mismatch at op {op}.");
                }
                Assert.Equal((long)reference.Count, f.Length, $"Length mismatch at op {op}.");
            }
        }
        Assert.True(reference.ToArray().AsSpan().SequenceEqual(DecryptAll(ms, dek)), "Final content mismatch after reopen.");
    }

    [Test(Covers = "Section 7: growing a file at an exact chunk boundary")]
    public static void AppendAtExactChunkBoundary_RoundTrips()
    {
        var dek = Dek();
        var first = RandomNumberGenerator.GetBytes(C);
        var second = RandomNumberGenerator.GetBytes(10);
        var ms = new MemoryStream();
        using (var f = EncryptedFile.Create(ms, dek))
        {
            f.Write(0, first);
            f.Write(C, second);      // old final chunk must become non-final
            f.SetLength(3 * C);      // grow again across two boundaries
            f.SetLength(C);          // shrink back to exactly one full chunk
            f.Write(C, second);
        }
        var back = DecryptAll(ms, dek);
        Assert.True(back.AsSpan(0, C).SequenceEqual(first) && back.AsSpan(C).SequenceEqual(second));
        using var reopened = EncryptedFile.Open(ms, dek);
        reopened.VerifyAll();
    }

    [Test(Covers = "Section 7 / AT-14: modified encrypted data detected")]
    public static void AnyFlippedBit_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 2 * C + 100);
        var rng = new Random(7);
        var positions = new List<long> { FormatV1.FileHeaderSize, FormatV1.FileHeaderSize + 12, FormatV1.FileHeaderSize + FormatV1.ChunkCiphertextSize - 1, ms.Length - 1 };
        for (int i = 0; i < 20; i++) { positions.Add(rng.NextInt64(FormatV1.FileHeaderSize, ms.Length)); }
        foreach (var pos in positions)
        {
            var copy = Copy(ms);
            copy.GetBuffer()[pos] ^= 0x01;
            ExpectIntegrityFailure(copy, dek);
        }
    }

    [Test(Covers = "Section 7: file ID in header tampered")]
    public static void ChangedFileId_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 100);
        var copy = Copy(ms);
        copy.GetBuffer()[10] ^= 0xFF;
        ExpectIntegrityFailure(copy, dek);
    }

    [Test(Covers = "Section 7: incorrect encryption key")]
    public static void WrongKey_IsDetected()
    {
        var (ms, _) = Encrypt(Dek(), 3 * C);
        ExpectIntegrityFailure(ms, Dek());
    }

    [Test(Covers = "Format: truncation detection (addition to Cryptomator scheme)")]
    public static void TruncationAtChunkBoundary_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 3 * C);
        var copy = Copy(ms);
        copy.SetLength(FormatV1.FileHeaderSize + 2 * FormatV1.ChunkCiphertextSize); // drop the whole last chunk
        ExpectIntegrityFailure(copy, dek);
    }

    [Test(Covers = "Format: truncation inside a chunk")]
    public static void TruncationInsideChunk_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 2 * C + 500);
        foreach (long cut in new long[] { 1, 27, 28, 400 })
        {
            var copy = Copy(ms);
            copy.SetLength(ms.Length - cut);
            ExpectIntegrityFailure(copy, dek);
        }
    }

    [Test(Covers = "Format: truncation to nothing")]
    public static void TruncationToHeaderOnly_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 1000);
        var copy = Copy(ms);
        copy.SetLength(FormatV1.FileHeaderSize);
        ExpectIntegrityFailure(copy, dek);
    }

    [Test(Covers = "Format: appended data")]
    public static void AppendedChunk_IsDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, C);
        var copy = Copy(ms);
        copy.Position = copy.Length;
        copy.Write(RandomNumberGenerator.GetBytes(FormatV1.ChunkOverhead + 10));
        ExpectIntegrityFailure(copy, dek);
    }

    [Test(Covers = "Format: chunk reordering")]
    public static void SwappedChunks_AreDetected()
    {
        var dek = Dek();
        var (ms, _) = Encrypt(dek, 3 * C);
        var bytes = ms.ToArray();
        int a = FormatV1.FileHeaderSize, b = a + FormatV1.ChunkCiphertextSize, len = FormatV1.ChunkCiphertextSize;
        var tmp = bytes.AsSpan(a, len).ToArray();
        bytes.AsSpan(b, len).CopyTo(bytes.AsSpan(a, len));
        tmp.CopyTo(bytes.AsSpan(b, len));
        ExpectIntegrityFailure(new MemoryStream(bytes, 0, bytes.Length, true, true), dek);
    }

    [Test(Covers = "Format: chunk moved from another file")]
    public static void ChunkFromAnotherFile_IsDetected()
    {
        var dek = Dek();
        var (ms1, _) = Encrypt(dek, 2 * C);
        var (ms2, _) = Encrypt(dek, 2 * C);
        var bytes = ms1.ToArray();
        ms2.ToArray().AsSpan(FormatV1.FileHeaderSize, FormatV1.ChunkCiphertextSize).CopyTo(bytes.AsSpan(FormatV1.FileHeaderSize));
        ExpectIntegrityFailure(new MemoryStream(bytes, 0, bytes.Length, true, true), dek);
    }

    [Test(Covers = "Section 7: nonce uniqueness")]
    public static void RewritingSameData_UsesFreshNonce()
    {
        var dek = Dek();
        var data = RandomNumberGenerator.GetBytes(100);
        var ms = new MemoryStream();
        using var f = EncryptedFile.Create(ms, dek);
        f.Write(0, data);
        var nonce1 = ms.ToArray().AsSpan(FormatV1.FileHeaderSize, FormatV1.NonceSize).ToArray();
        f.Write(0, data);
        var nonce2 = ms.ToArray().AsSpan(FormatV1.FileHeaderSize, FormatV1.NonceSize).ToArray();
        Assert.False(nonce1.AsSpan().SequenceEqual(nonce2), "Nonce was reused on rewrite.");
    }

    [Test(Covers = "Key separation: same DEK, different files")]
    public static void SamePlaintextInTwoFiles_GivesDifferentCiphertext()
    {
        var dek = Dek();
        var plain = new byte[1000];
        var a = new MemoryStream(); var b = new MemoryStream();
        using (var f = EncryptedFile.Create(a, dek)) { f.Write(0, plain); }
        using (var f = EncryptedFile.Create(b, dek)) { f.Write(0, plain); }
        Assert.False(a.ToArray().AsSpan(FormatV1.FileHeaderSize).SequenceEqual(b.ToArray().AsSpan(FormatV1.FileHeaderSize)));
    }

    [Test]
    public static void ShortDek_IsRejected() =>
        Assert.Throws<ArgumentException>(() => EncryptedFile.Create(new MemoryStream(), new byte[16]));

    [Test(Covers = "Section 33 (informational only, not representative hardware)")]
    public static void Throughput_Informational()
    {
        var dek = Dek();
        var data = RandomNumberGenerator.GetBytes(32 * 1024 * 1024);
        var ms = new MemoryStream(data.Length + 1_000_000);
        var sw = Stopwatch.StartNew();
        using (var f = EncryptedFile.Create(ms, dek)) { f.Write(0, data); }
        var enc = sw.Elapsed;
        sw.Restart();
        var back = DecryptAll(ms, dek);
        var dec = sw.Elapsed;
        Assert.True(back.AsSpan().SequenceEqual(data));
        Console.WriteLine($"      32 MiB in memory: encrypt {32 / enc.TotalSeconds:F0} MiB/s, decrypt {32 / dec.TotalSeconds:F0} MiB/s ({System.Runtime.InteropServices.RuntimeInformation.OSDescription}, {Environment.ProcessorCount} CPUs)");
    }
}
