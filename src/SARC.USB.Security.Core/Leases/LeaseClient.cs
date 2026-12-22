using System.Security.Cryptography;
using SARC.USB.Security.Core.Sessions;
using SARC.USB.Security.Core.Time;

namespace SARC.USB.Security.Core.Leases;

public enum LeaseValidationStatus
{
    Accepted = 0,
    NoPendingRequest,
    BadSignature,
    UnsupportedFormat,
    WrongSession,
    WrongDevice,
    WrongComputer,
    NonceMismatch,
    StaleSequence,
    InvalidValidity,
    AlreadyExpired,
}

/// <summary>A lease the client has validated, with its expiry on the local monotonic clock.</summary>
public sealed record ActiveLease(AuthorizationLease Lease, TimeSpan ExpiresAtMonotonic);

/// <summary>
/// Client side of the lease protocol for one session. Holds at most one outstanding request;
/// creating a new request invalidates the previous one, and accepting a response consumes it,
/// so a captured response cannot be replayed (requirement 22).
///
/// The validated lease lives only in memory. Nothing here is written to disk, so there is no
/// reusable offline authorization token.
/// </summary>
public sealed class LeaseClient
{
    private readonly object _gate = new();
    private readonly Guid _sessionId;
    private readonly Guid _deviceId;
    private readonly Guid _computerId;
    private readonly ILeaseSignatureVerifier _verifier;
    private readonly IMonotonicClock _clock;
    private readonly TimeSpan _maxValidity;

    private ulong _requestSequence;
    private ulong _lastLeaseSequence;
    private Pending? _pending;

    private sealed record Pending(byte[] Nonce, TimeSpan SentAt);

    public LeaseClient(Guid sessionId, Guid deviceId, Guid computerId, ILeaseSignatureVerifier verifier, IMonotonicClock clock, SessionOptions options)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _sessionId = sessionId;
        _deviceId = deviceId;
        _computerId = computerId;
        _verifier = verifier;
        _clock = clock;
        _maxValidity = options.LeaseDuration;
    }

    /// <summary>Builds the next heartbeat request. Call immediately before sending it.</summary>
    public LeaseRequest CreateRequest(int presentedKeyVersion)
    {
        var nonce = RandomNumberGenerator.GetBytes(LeaseRequest.NonceLength);
        lock (_gate)
        {
            _requestSequence = checked(_requestSequence + 1);
            _pending = new Pending(nonce, _clock.Now);
            return new LeaseRequest
            {
                SessionId = _sessionId,
                DeviceId = _deviceId,
                PresentedKeyVersion = presentedKeyVersion,
                ClientNonce = (byte[])nonce.Clone(),
                RequestSequence = _requestSequence,
            };
        }
    }

    public LeaseValidationStatus TryAccept(SignedLease signedLease, out ActiveLease? active)
    {
        ArgumentNullException.ThrowIfNull(signedLease);
        active = null;
        var lease = signedLease.Lease;

        lock (_gate)
        {
            if (_pending is null) { return LeaseValidationStatus.NoPendingRequest; }

            byte[] signedBytes;
            try { signedBytes = lease.ToSignedBytes(); }
            catch (InvalidOperationException) { return LeaseValidationStatus.UnsupportedFormat; }

            if (!_verifier.Verify(lease.SigningKeyId, signedBytes, signedLease.Signature)) { return LeaseValidationStatus.BadSignature; }
            if (lease.SessionId != _sessionId) { return LeaseValidationStatus.WrongSession; }
            if (lease.DeviceId != _deviceId) { return LeaseValidationStatus.WrongDevice; }
            if (lease.ComputerId != _computerId) { return LeaseValidationStatus.WrongComputer; }
            if (!CryptographicOperations.FixedTimeEquals(lease.ClientNonce, _pending.Nonce)) { return LeaseValidationStatus.NonceMismatch; }
            if (lease.LeaseSequence <= _lastLeaseSequence) { return LeaseValidationStatus.StaleSequence; }
            if (lease.Validity <= TimeSpan.Zero || lease.Validity > _maxValidity) { return LeaseValidationStatus.InvalidValidity; }

            // Count validity from when the request was SENT, not when the reply arrived:
            // network delay can only shorten the lease, never lengthen it.
            var expiresAt = _pending.SentAt + lease.Validity;
            _pending = null; // single use
            if (_clock.Now >= expiresAt) { return LeaseValidationStatus.AlreadyExpired; }

            _lastLeaseSequence = lease.LeaseSequence;
            active = new ActiveLease(lease, expiresAt);
            return LeaseValidationStatus.Accepted;
        }
    }
}
