using SARC.USB.WindowsService;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SARCUSBSecure");
builder.Services.Configure<ServiceSettings>(builder.Configuration.GetSection("SarcUsb"));
builder.Services.AddSingleton<StatusStore>();
builder.Services.AddHostedService<ReadinessMonitor>();
builder.Services.AddHostedService<DriveWatcher>();
builder.Services.AddHostedService<PipeServer>();

await builder.Build().RunAsync().ConfigureAwait(false);
