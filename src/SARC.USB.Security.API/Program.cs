using System.Security.Cryptography.X509Certificates;
using SARC.USB.Security.API;

// SarcUsbServer.exe                       run the Security API
// SarcUsbServer.exe --export-public-key  print the lease-signing public key for client pinning
if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("SARC USB Secure server runs on Windows Server (keys are kept in the Windows key store).");
    return 2;
}

var config = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false)
    .AddEnvironmentVariables("SARCUSB_")
    .Build();
var settings = config.GetSection("SarcUsbServer").Get<ApiSettings>() ?? new ApiSettings();

if (args.Contains("--export-public-key"))
{
    Console.WriteLine(WindowsLeaseSigningKey.ExportPublicKey(settings.SigningKeyName));
    return 0;
}

settings.Validate();

X509Certificate2 serverCert;
using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
{
    store.Open(OpenFlags.ReadOnly);
    serverCert = store.Certificates.Find(X509FindType.FindByThumbprint, settings.ServerCertificateThumbprint, validOnly: false)
        .OfType<X509Certificate2>().FirstOrDefault()
        ?? throw new InvalidOperationException($"Server TLS certificate {settings.ServerCertificateThumbprint} not found in LocalMachine\\My.");
}
var cas = settings.TrustedCaCertificateFiles.Select(f => X509CertificateLoader.LoadCertificateFromFile(f)).ToList();

var deps = new SecurityApiDependencies(
    serverCert,
    cas,
    WindowsLeaseSigningKey.LoadOrCreate(settings.SigningKeyName),
    new DirectoryNotConfigured(),        // replaced by the LDAP implementation in the next step
    new UserIdentityNotConfigured());    // replaced by Kerberos (Negotiate) in the next step

var app = SecurityApiHost.Build(settings, deps, args);
Console.Error.WriteLine("WARNING: Active Directory and user authentication are not connected yet. Every lease request will be refused (fail closed).");
await app.RunAsync().ConfigureAwait(false);
return 0;
