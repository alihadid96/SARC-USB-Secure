using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;

namespace SARC.USB.Security.Core.Leases;

public enum LeaseIssueStatus
{
    Issued = 0,
    Replay,
    RequestMismatch,
    NotAuthorized,
    WindowClosed,
}

public sealed record LeaseIssueResult(LeaseIssueStatus Status, SignedLease? Lease, string Detail);

/// <summary>
/// Server side of periodic reauthorization: every heartbeat goes through the replay guard
/// and a fresh policy decision before a new lease is signed. The server never extends a lease;
/// it only issues new ones in reply to fresh, authorized requests.
/// </summary>
public sealed class LeaseIssuer
{
    private readonly ILeaseSigner _signer;
    private readonly IReplayGuard _replay;
    private readonly TimeSpan _leaseDuration;

    public LeaseIssuer(ILeaseSigner signer, IReplayGuard replayGuard, TimeSpan leaseDuration)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(replayGuard);
        if (leaseDuration <= TimeSpan.Zero || leaseDuration > Sessions.SessionOptions.AbsoluteMaxLease)
        {
            throw new ArgumentOutOfRangeException(nameof(leaseDuration));
        }
        _signer = signer;
        _replay = replayGuard;
        _leaseDuration = leaseDuration;
    }

    /// <param name="decision">A policy decision computed for <em>this</em> request at <paramref name="serverNowUtc"/>.</param>
    public LeaseIssueResult Issue(LeaseRequest request, ValidatedPrincipal principal, AccessDecision decision, DateTimeOffset serverNowUtc)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(decision);

        var replay = _replay.CheckAndRecord(request, serverNowUtc);
        if (replay != ReplayCheckResult.Accepted)
        {
            return new(LeaseIssueStatus.Replay, null, replay.ToString());
        }

        if (!decision.IsGranted)
        {
            return new(LeaseIssueStatus.NotAuthorized, null, decision.Reason.ToString());
        }

        var validity = _leaseDuration;
        if (decision.NotAfterUtc is { } notAfter)
        {
            var remaining = notAfter - serverNowUtc;
            if (remaining <= TimeSpan.Zero) { return new(LeaseIssueStatus.WindowClosed, null, "Authorization window has ended."); }
            if (remaining < validity) { validity = remaining; }
        }

        var sequence = _replay.NextLeaseSequence(request.SessionId);

        var lease = new AuthorizationLease
        {
            LeaseId = Guid.NewGuid(),
            SessionId = request.SessionId,
            DeviceId = request.DeviceId,
            ComputerId = principal.ComputerId.Value,
            UserId = principal.UserId.Value,
            Rights = decision.Rights,
            KeyVersion = request.PresentedKeyVersion,
            ClientNonce = (byte[])request.ClientNonce.Clone(),
            LeaseSequence = sequence,
            Validity = validity,
            IssuedAtUtc = serverNowUtc,
            SigningKeyId = _signer.KeyId,
        };
        return new(LeaseIssueStatus.Issued, new SignedLease(lease, _signer.Sign(lease.ToSignedBytes())), "OK");
    }

    public void EndSession(Guid sessionId) => _replay.EndSession(sessionId);
}
