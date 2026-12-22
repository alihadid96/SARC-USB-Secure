using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using SARC.USB.Data;
using SARC.USB.Data.Sqlite;
using SARC.USB.Security.Core.Leases;

namespace SARC.USB.Security.API;

/// <summary>Everything the host needs that is not plain configuration. Tests pass their own; Program passes production ones.</summary>
public sealed record SecurityApiDependencies(
    X509Certificate2 ServerCertificate,
    IReadOnlyList<X509Certificate2> TrustedCas,
    ILeaseSigner Signer,
    IDirectoryService Directory,
    IUserIdentityProvider Users);

/// <summary>
/// Builds the Security API web host: HTTPS only, TLS 1.2/1.3, client certificate required at the TLS handshake,
/// validated against the pinned SARC CA (not the Windows trust store). Then the full checks run per request.
/// </summary>
public static class SecurityApiHost
{
    public static WebApplication Build(ApiSettings settings, SecurityApiDependencies deps, string[]? args = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(deps);
        settings.Validate();

        var builder = WebApplication.CreateSlimBuilder(args ?? []);
        var validator = new MachineCertificateValidator(deps.TrustedCas, settings.ParsedRevocationMode, settings.TpmAttestationPolicyOids);
        var db = UsbSecureDatabase.OpenAndMigrate(string.IsNullOrWhiteSpace(settings.DatabasePath) ? UsbSecureDatabase.DefaultPath : settings.DatabasePath);
        var issuer = new LeaseIssuer(deps.Signer, new SqliteReplayGuard(db, TimeSpan.FromMinutes(settings.NonceRetentionMinutes)), TimeSpan.FromSeconds(settings.LeaseSeconds));

        builder.Services.AddSingleton(settings);
        builder.Services.AddSingleton(validator);
        builder.Services.AddSingleton(db);
        builder.Services.AddSingleton(new UsbSecureRepository(db));
        builder.Services.AddSingleton(deps.Directory);
        builder.Services.AddSingleton(deps.Users);
        builder.Services.AddSingleton(issuer);
        builder.Services.AddSingleton<LeaseService>();

        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = 16 * 1024;
            k.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
            var address = settings.LoopbackOnly ? IPAddress.Loopback : IPAddress.Any;
            k.Listen(address, settings.HttpsPort, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = deps.ServerCertificate;
                https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                https.CheckCertificateRevocation = false; // revocation is checked by MachineCertificateValidator, fail-closed
                // Only certificates that chain to the SARC CA complete the handshake. Expiry/revocation are
                // reported per request so the client can show a precise message.
                https.ClientCertificateValidation = (cert, _, _) => cert is not null && validator.Validate(cert, DateTimeOffset.UtcNow).ChainValid;
            }));
        });

        var app = builder.Build();

        app.MapGet("/v1/health", () => Results.Ok(new { status = "ok" }));

        app.MapPost("/v1/lease", async (HttpContext ctx, LeaseRequestWire body, LeaseService service, IUserIdentityProvider users) =>
        {
            var cert = await ctx.Connection.GetClientCertificateAsync().ConfigureAwait(false);
            var (status, response) = service.Handle(cert, body, users.Resolve(ctx), DateTimeOffset.UtcNow);
            return Results.Json(response, statusCode: status);
        });

        app.Lifetime.ApplicationStopped.Register(db.Dispose);
        return app;
    }
}
