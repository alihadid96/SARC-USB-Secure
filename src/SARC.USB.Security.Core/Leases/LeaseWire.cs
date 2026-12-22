using SARC.USB.Security.Core.Authorization;

namespace SARC.USB.Security.Core.Leases;

/// <summary>
/// JSON shape of a lease request on the network (client service → Security API).
/// Byte arrays travel as base64. Nothing here is trusted until the server checks it.
/// </summary>
public sealed record LeaseRequestWire(Guid SessionId, Guid DeviceId, int PresentedKeyVersion, string ClientNonce, ulong RequestSequence)
{
    public static LeaseRequestWire From(LeaseRequest r)
    {
        ArgumentNullException.ThrowIfNull(r);
        return new(r.SessionId, r.DeviceId, r.PresentedKeyVersion, Convert.ToBase64String(r.ClientNonce), r.RequestSequence);
    }

    /// <summary>Returns null if the nonce is not valid base64 of the right length.</summary>
    public LeaseRequest? ToRequest()
    {
        byte[] nonce;
        try { nonce = Convert.FromBase64String(ClientNonce ?? ""); }
        catch (FormatException) { return null; }
        if (nonce.Length != LeaseRequest.NonceLength) { return null; }
        return new LeaseRequest { SessionId = SessionId, DeviceId = DeviceId, PresentedKeyVersion = PresentedKeyVersion, ClientNonce = nonce, RequestSequence = RequestSequence };
    }
}

/// <summary>
/// JSON shape of a signed lease. Every signed field is carried exactly (times as ticks), so the client can
/// rebuild <see cref="AuthorizationLease.ToSignedBytes"/> and verify the signature after transport.
/// </summary>
public sealed record SignedLeaseWire(
    Guid LeaseId, Guid SessionId, Guid DeviceId, Guid ComputerId, Guid UserId, int Rights, int KeyVersion,
    string ClientNonce, ulong LeaseSequence, long ValidityTicks, long IssuedAtUtcTicks, string SigningKeyId, string Signature)
{
    public static SignedLeaseWire From(SignedLease s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var l = s.Lease;
        return new(l.LeaseId, l.SessionId, l.DeviceId, l.ComputerId, l.UserId, (int)l.Rights, l.KeyVersion,
            Convert.ToBase64String(l.ClientNonce), l.LeaseSequence, l.Validity.Ticks, l.IssuedAtUtc.UtcTicks, l.SigningKeyId,
            Convert.ToBase64String(s.Signature));
    }

    /// <summary>Rebuilds the signed lease. The caller must still verify it with <see cref="LeaseClient.TryAccept"/>.</summary>
    public SignedLease ToSignedLease() => new(new AuthorizationLease
    {
        LeaseId = LeaseId,
        SessionId = SessionId,
        DeviceId = DeviceId,
        ComputerId = ComputerId,
        UserId = UserId,
        Rights = (AccessRights)Rights,
        KeyVersion = KeyVersion,
        ClientNonce = Convert.FromBase64String(ClientNonce),
        LeaseSequence = LeaseSequence,
        Validity = TimeSpan.FromTicks(ValidityTicks),
        IssuedAtUtc = new DateTimeOffset(IssuedAtUtcTicks, TimeSpan.Zero),
        SigningKeyId = SigningKeyId,
    }, Convert.FromBase64String(Signature));
}

/// <summary>Server answer to a lease request. On refusal, <see cref="Reason"/> is a stable code the client maps to a message.</summary>
public sealed record LeaseResponseWire(bool Granted, string Reason, SignedLeaseWire? Lease);
