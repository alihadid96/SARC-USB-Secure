using System.Runtime.Versioning;
using System.Windows;
using SARC.USB.Client.ViewModels;

namespace SARC.USB.Client;

[SupportedOSPlatform("windows")]
public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
        Loaded += async (_, _) => await _vm.RefreshAsync().ConfigureAwait(true);
    }
}
