using System.Security.Cryptography;

namespace SARC.USB.Security.Core.Leases;

/// <summary>
/// Server-side lease signing key. In production this must be backed by an HSM or a
/// non-exportable CNG/KSP key (see ARCHITECTURE.md); <see cref="EcdsaLeaseSigner"/> is the
/// software implementation used for development and tests.
/// </summary>
public interface ILeaseSigner
{
    string KeyId { get; }
    byte[] Sign(byte[] data);
}

/// <summary>Verifies lease signatures on the client with pinned server public keys.</summary>
public interface ILeaseSignatureVerifier
{
    bool Verify(string keyId, byte[] data, byte[] signature);
}

/// <summary>ECDSA P-256 / SHA-256 signer (IEEE P1363 signature format).</summary>
public sealed class EcdsaLeaseSigner : ILeaseSigner, IDisposable
{
    private readonly ECDsa _key;

    public EcdsaLeaseSigner(string keyId, ECDsa key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeySize != 256) { throw new ArgumentException("A P-256 key is required.", nameof(key)); }
        KeyId = keyId;
        _key = key;
    }

    public string KeyId { get; }

    public byte[] Sign(byte[] data) => _key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public void Dispose() => _key.Dispose();
}

/// <summary>
/// Holds the server public keys the client trusts, by key ID. Keys are provisioned at
/// installation / via signed configuration, never accepted from a lease response.
/// </summary>
public sealed class PinnedEcdsaVerifier : ILeaseSignatureVerifier, IDisposable
{
    private readonly Dictionary<string, ECDsa> _keys = new(StringComparer.Ordinal);

    public void AddTrustedKey(string keyId, ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
        if (ecdsa.KeySize != 256)
        {
            ecdsa.Dispose();
            throw new ArgumentException("A P-256 key is required.", nameof(subjectPublicKeyInfo));
        }
        if (_keys.Remove(keyId, out var old)) { old.Dispose(); }
        _keys[keyId] = ecdsa;
    }

    public bool Verify(string keyId, byte[] data, byte[] signature)
    {
        if (keyId is null || data is null || signature is null) { return false; }
        if (!_keys.TryGetValue(keyId, out var key)) { return false; }
        try
        {
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        foreach (var k in _keys.Values) { k.Dispose(); }
        _keys.Clear();
    }
}
