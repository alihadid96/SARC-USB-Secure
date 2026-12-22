using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using SARC.USB.Client.Services;
using SARC.USB.Ipc;
using SARC.USB.Security.Core.Readiness;

namespace SARC.USB.Client.ViewModels;

internal sealed class RelayCommand(Func<Task> execute) : ICommand
{
    private bool _running;
    public event EventHandler? CanExecuteChanged;
    public bool CanExecute(object? parameter) => !_running;

    public async void Execute(object? parameter)
    {
        if (_running) { return; }
        _running = true;
        CanExecuteChanged?.Invoke(this, EventArgs.Empty);
        try { await execute().ConfigureAwait(true); }
        finally
        {
            _running = false;
            CanExecuteChanged?.Invoke(this, EventArgs.Empty);
        }
    }
}

internal sealed record DriveRow(string Title, string Details, string StatusText, Brush StatusBrush, string EncryptText, string UnlockText,
    string LockText, string EjectText, string NotYetText);

internal sealed record CheckRow(string Icon, Brush IconBrush, string Message, string? Fix, Visibility FixVisibility);

[SupportedOSPlatform("windows")]
internal sealed class MainViewModel : INotifyPropertyChanged
{
    private static readonly Brush Green = Frozen(0x2E, 0x7D, 0x32);
    private static readonly Brush Amber = Frozen(0xB2, 0x6A, 0x00);
    private static readonly Brush Red = Frozen(0xC6, 0x28, 0x28);
    private static readonly Brush Grey = Frozen(0x75, 0x75, 0x75);
    private static readonly Brush BannerOk = Frozen(0xE8, 0xF5, 0xE9);
    private static readonly Brush BannerWarn = Frozen(0xFF, 0xF3, 0xE0);
    private static readonly Brush BannerBlocked = Frozen(0xFD, 0xE0, 0xE0);

    private bool _arabic = true;
    private bool _fromService;
    private StatusResponse? _status;

    public MainViewModel()
    {
        RefreshCommand = new RelayCommand(RefreshAsync);
        ToggleLanguageCommand = new RelayCommand(() => { _arabic = !_arabic; Rebuild(); return Task.CompletedTask; });
        Rebuild();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ICommand RefreshCommand { get; }
    public ICommand ToggleLanguageCommand { get; }
    public ObservableCollection<DriveRow> Drives { get; } = [];
    public ObservableCollection<CheckRow> Checks { get; } = [];

    public FlowDirection FlowDirection => _arabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
    public string WindowTitle => $"SARC USB Secure — {T("Org")}";
    public string OrgName => T("Org");
    public string LanguageButtonText => T("LanguageButton");
    public string DevicesHeader => T("Devices");
    public string RefreshText => T("Refresh");
    public string NoDevicesText => T("NoDevices");
    public string ComputerHeader => T("Computer");
    public Visibility NoDevicesVisibility => _status is not null && Drives.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

    public string ServiceBannerText
    {
        get
        {
            if (_status is null) { return T("Checking"); }
            var text = _fromService ? T("ServiceConnected") : T("ServiceMissing");
            if (_status.RecentlyBlocked.Count > 0) { text = T("BlockedBanner") + " " + text; }
            if (_fromService && _status.UsbEnforcement == "AuditOnly") { text += T("AuditMode"); }
            return _status.CentralServerConfigured ? text : text + T("ServerNotConfigured");
        }
    }

    public Brush ServiceBannerBrush => _status?.RecentlyBlocked.Count > 0 ? BannerBlocked
        : _fromService && _status?.CentralServerConfigured == true ? BannerOk : BannerWarn;

    public string VerdictText => _status?.Readiness is not { } r ? T("Checking") : r.Verdict == ReadinessVerdict.Ready ? T("Ready") : T("NeedsAction");
    public Brush VerdictBrush => _status?.Readiness?.Verdict == ReadinessVerdict.Ready ? Green : Red;

    public string VersionText
    {
        get
        {
            var app = Short(typeof(MainViewModel).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?");
            return _status is null ? $"{T("Version")} {app}" : $"{T("Version")} {app} · service {Short(_status.ServiceVersion)}";
        }
    }

    public async Task RefreshAsync()
    {
        _status = null;
        Rebuild();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        (_fromService, _status) = await StatusSource.GetAsync(cts.Token).ConfigureAwait(true);
        Rebuild();
    }

    private void Rebuild()
    {
        Drives.Clear();
        foreach (var d in (_status?.Drives ?? []).Concat(_status?.RecentlyBlocked ?? []))
        {
            var (text, brush) = d.Status switch
            {
                DriveStatus.SarcEncrypted => (T("StatusEncrypted"), Green),
                DriveStatus.Damaged => (T("StatusDamaged"), Red),
                DriveStatus.Blocked => (T("StatusBlocked"), Red),
                _ => (T("StatusPlain"), Grey),
            };
            var label = string.IsNullOrWhiteSpace(d.Label) ? d.Root : $"{d.Label} ({d.Root.TrimEnd('\\')})";
            var details = $"{T("Size")}: {(d.TotalBytes / 1e9).ToString("0.0", CultureInfo.InvariantCulture)} GB";
            if (d.DeviceId is { } id) { details += $" · {T("Id")}: {id.ToString()[..8]}"; }
            if (d.Problem is not null) { details += $" · {d.Problem}"; }
            Drives.Add(new DriveRow(label, details, text, brush, T("Encrypt"), T("Unlock"), T("Lock"), T("Eject"), T("NotYet")));
        }

        Checks.Clear();
        foreach (var c in _status?.Readiness?.Checks ?? [])
        {
            var (icon, brush) = c.Status switch
            {
                CheckStatus.Pass => ("✔", Green),
                CheckStatus.Warning => ("!", Amber),
                CheckStatus.Fail => ("✖", Red),
                _ => ("?", Grey),
            };
            var fix = _arabic ? c.FixAr : c.FixEn;
            Checks.Add(new CheckRow(icon, brush, _arabic ? c.MessageAr : c.MessageEn,
                fix is null ? null : $"{T("Fix")} {fix}", fix is null ? Visibility.Collapsed : Visibility.Visible));
        }

        OnPropertyChanged(string.Empty); // refresh every bound text after a language or data change
    }

    private string T(string key) => Strings.Get(key, _arabic);

    /// <summary>"0.4.0+e50d9225…" → "0.4.0 (e50d922)".</summary>
    private static string Short(string version)
    {
        var plus = version.IndexOf('+', StringComparison.Ordinal);
        return plus < 0 ? version : $"{version[..plus]} ({version[(plus + 1)..Math.Min(version.Length, plus + 8)]})";
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private static SolidColorBrush Frozen(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
