using System.Security.Cryptography.X509Certificates;
using SARC.USB.Data;
using SARC.USB.Security.Core.Authorization;
using SARC.USB.Security.Core.Identity;
using SARC.USB.Security.Core.Leases;
using SARC.USB.Security.Core.Trust;

namespace SARC.USB.Security.API;

/// <summary>
/// The unlock / heartbeat decision (section 9, steps 6–15). Every step must pass; any failure is a refusal with a
/// stable reason code. Requests are handled one at a time because they share one SQLite connection; this is far
/// faster than SARC's request rate (one heartbeat per open USB every 30 s).
/// </summary>
public sealed class LeaseService(
    ApiSettings settings,
    MachineCertificateValidator validator,
    UsbSecureRepository repository,
    IDirectoryService directory,
    LeaseIssuer issuer)
{
    private readonly Lock _gate = new();

    public (int HttpStatus, LeaseResponseWire Response) Handle(X509Certificate2? clientCertificate, LeaseRequestWire? body, UserIdentity? user, DateTimeOffset now)
    {
        lock (_gate)
        {
            var correlation = Guid.NewGuid();
            var (status, response, computer, deviceId) = Decide(clientCertificate, body, user, now);
            repository.WriteAccessLog(correlation, "LeaseRequest", deviceId, computer, user?.UserId, response.Granted, response.Granted ? null : response.Reason, now);
            return (status, response);
        }
    }

    private (int, LeaseResponseWire, DirectoryObjectId?, Guid?) Decide(X509Certificate2? cert, LeaseRequestWire? body, UserIdentity? user, DateTimeOffset now)
    {
        if (cert is null) { return Deny(401, "NoClientCertificate"); }
        var request = body?.ToRequest();
        if (request is null) { return Deny(400, "MalformedRequest"); }
        Guid deviceId = request.DeviceId;

        // Steps 7–8: certificate chain to the pinned SARC CA, validity, revocation (fail closed).
        var check = validator.Validate(cert, now);
        if (!check.ChainValid) { return Deny(403, "CertificateNotTrusted", null, deviceId); }
        if (!check.WithinValidityPeriod) { return Deny(403, "CertificateExpired", null, deviceId); }
        if (check.Revocation == RevocationStatus.Revoked) { return Deny(403, "CertificateRevoked", null, deviceId); }
        if (check.Revocation != RevocationStatus.Good) { return Deny(503, "RevocationCheckUnavailable", null, deviceId); }

        // The certificate must be registered to a known computer (scenario C).
        var computer = repository.FindComputerByCertificate(check.ThumbprintSha256);
        if (computer is null) { return Deny(403, "ComputerNotRegistered", null, deviceId); }
        var computerId = computer.AdComputerObjectId;
        if (computer.Status == "Pending") { return Deny(403, "ComputerPendingApproval", computerId, deviceId); }

        // Steps 9–10: AD account and group, looked up live by objectGUID.
        var ad = directory.GetComputer(computerId);
        if (ad is null) { return Deny(503, "DirectoryUnavailable", computerId, deviceId); }
        if (user is null) { return Deny(403, "UserNotAuthenticated", computerId, deviceId); }

        var evidence = new EndpointEvidence
        {
            CertificateChainValid = check.ChainValid,
            CertificateWithinValidityPeriod = check.WithinValidityPeriod,
            CertificateRevocation = check.Revocation,
            PrivateKeyIsTpm20NonExportable = check.TpmAttestationPolicyPresent && computer.CertificateTpmAttested,
            TpmKeyAttestationVerified = check.TpmAttestationPolicyPresent,
            OperatingSystemSupportedAndPatched = ad.OperatingSystemSupported,
            MachineCertificateSha256 = check.ThumbprintSha256,
        };
        CompatibilityApproval? approval = computer.TrustLevel == "Compatibility" && computer.CompatibilityApprovedUntilUtc is { } until
            ? new CompatibilityApproval
            {
                MachineCertificateSha256 = check.ThumbprintSha256,
                ApprovedUntilUtc = until,
                SecurityExceptionReference = computer.CompatibilityExceptionRef ?? "",
                AdditionalControlsReference = computer.CompatibilityExceptionRef ?? "",
                ApprovedBy = "dashboard",
            }
            : null;
        var trust = EndpointTrustEvaluator.Evaluate(evidence, approval, new EndpointTrustPolicy(), now);

        var principal = ValidatedPrincipal.FromServerValidation(user.UserId, computerId, user.GroupIds, user.DepartmentIds,
            IdentityValidationSource.ServerSideKerberos, check.ThumbprintSha256);
        var machine = new MachineRecord
        {
            ComputerId = computerId,
            Revoked = computer.Status == "Revoked",
            AdAccountEnabled = ad.Exists && ad.Enabled,
            InAuthorizedComputerGroup = ad.InAuthorizedComputerGroup,
        };

        // Steps 11–13: USB registration, revocation, policy, concurrent sessions.
        var device = repository.GetDevice(deviceId);
        var sessions = repository.GetActiveSessions(deviceId, now - TimeSpan.FromSeconds(2 * settings.LeaseSeconds));
        var decision = new AccessPolicyEvaluator(repository.GetRules()).Evaluate(new AccessRequestContext
        {
            Principal = principal,
            DeviceId = deviceId,
            PresentedKeyVersion = request.PresentedKeyVersion,
            SessionId = request.SessionId,
            EndpointTrust = trust,
            ServerNowUtc = now,
        }, device, machine, sessions);

        // Steps 14–15: replay guard, then a short signed lease.
        var issued = issuer.Issue(request, principal, decision, now);
        switch (issued.Status)
        {
            case LeaseIssueStatus.Replay: return Deny(409, "Replay", computerId, deviceId);
            case LeaseIssueStatus.NotAuthorized: return Deny(403, decision.Reason.ToString(), computerId, deviceId);
            case LeaseIssueStatus.WindowClosed: return Deny(403, "AccessWindowClosed", computerId, deviceId);
            case LeaseIssueStatus.RequestMismatch: return Deny(400, "RequestMismatch", computerId, deviceId);
        }

        // Step 17: session registered; a session ID cannot be continued from another machine or user.
        if (!repository.RecordHeartbeat(request.SessionId, deviceId, computer.ComputerId, user.UserId, decision.Rights, now))
        {
            return Deny(403, "SessionConflict", computerId, deviceId);
        }
        return (200, new LeaseResponseWire(true, "Granted", SignedLeaseWire.From(issued.Lease!)), computerId, deviceId);
    }

    private static (int, LeaseResponseWire, DirectoryObjectId?, Guid?) Deny(int status, string reason, DirectoryObjectId? computer = null, Guid? device = null) =>
        (status, new LeaseResponseWire(false, reason, null), computer, device);
}
