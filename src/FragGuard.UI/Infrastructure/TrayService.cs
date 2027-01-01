using System.Windows;
using System.Windows.Controls;
using FragGuard.Shared.Models;
using FragGuard.UI.ViewModels;
using H.NotifyIcon;
using H.NotifyIcon.Core;

namespace FragGuard.UI.Infrastructure;

/// <summary>
/// Icono de la bandeja + notificaciones.
///
/// Política de notificaciones (requisito del modo juego):
///  - Amenaza MALICIOSA bloqueada → siempre (es crítica).
///  - Cheat en ejecución → siempre (riesgo de robo de cuenta y de baneo).
///  - Archivo sospechoso / escaneo terminado → se silencian durante el modo juego si así está configurado.
/// Además, Windows suprime por sí mismo los toasts mientras hay un juego en pantalla completa exclusiva.
/// </summary>
public sealed class TrayService : IDisposable
{
    private TaskbarIcon _icon;
    private readonly Func<TaskbarIcon> _createIcon;
    private readonly System.Windows.Threading.DispatcherTimer _retry = new() { Interval = TimeSpan.FromSeconds(5) };
    private bool _disposed;
    private readonly MainViewModel _vm;

    public TrayService(MainViewModel vm, Action showWindow, Action quickScan, Action exit)
    {
        _vm = vm;

        var menu = new ContextMenu();
        menu.Items.Add(MenuItem("Abrir FragGuard", showWindow));
        menu.Items.Add(MenuItem("Escaneo rápido", quickScan));
        menu.Items.Add(new Separator());
        menu.Items.Add(MenuItem("Salir (la protección sigue activa)", exit));

        _createIcon = () => new TaskbarIcon
        {
            ToolTipText = Tooltip,
            IconSource = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Assets/fragguard.ico")),
            ContextMenu = menu,
            NoLeftClickDelay = true
        };
        _icon = _createIcon();
        _showWindow = showWindow;
        _retry.Tick += (_, _) => Recreate();
        try { Activate(); }
        catch (InvalidOperationException) { _retry.Start(); }
        vm.PropertyChanged += OnChanged;
    }

    private readonly Action _showWindow;
    private void Activate()
    {
        _icon.TrayLeftMouseUp += (_, _) => _showWindow();
        // Sin "efficiency mode" global: lo gestionamos nosotros al ocultar/mostrar la ventana.
        _icon.ForceCreate(enablesEfficiencyMode: false);
    }

    private void Recreate()
    {
        if (_disposed) return;
        try
        {
            try { _icon.Dispose(); } catch (InvalidOperationException) { }
            _icon = _createIcon();
            Activate();
            _retry.Stop();
        }
        catch (InvalidOperationException) { /* El shell aún no está disponible. */ }
    }

    private void OnChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is not (nameof(MainViewModel.GameModeActive) or nameof(MainViewModel.IsConnected))) return;
        if (!_icon.Dispatcher.CheckAccess())
        {
            _icon.Dispatcher.BeginInvoke(UpdateTooltip);
            return;
        }
        UpdateTooltip();
    }

    private static MenuItem MenuItem(string header, Action action)
    {
        var item = new MenuItem { Header = header };
        item.Click += (_, _) => action();
        return item;
    }

    private string Tooltip => !_vm.IsConnected ? "FragGuard · servicio no disponible"
            : _vm.GameModeActive ? "FragGuard · modo juego activo"
            : "FragGuard · protegido";

    private void UpdateTooltip()
    {
        if (_disposed || _retry.IsEnabled) return;
        try { _icon.ToolTipText = Tooltip; }
        catch (InvalidOperationException ex)
        {
            Serilog.Log.Warning(ex, "Se reintentará crear el icono de FragGuard");
            _retry.Start();
        }
    }

    private bool Silenced => _vm.GameModeActive && (_vm.CurrentSettings?.SilenceNonCriticalInGameMode ?? true);

    public void NotifyThreat(DetectionDto d)
    {
        bool critical = d.Verdict == FileVerdict.Malicious || d.Threats.Any(t => t.Severity == ThreatSeverity.Critical);
        if (!critical && Silenced)
            return;

        string file = System.IO.Path.GetFileName(d.FilePath);
        string title = NotificationTitle(d.Action, critical);
        string action = d.Action switch
        {
            ThreatAction.ProcessTerminated => "Proceso detenido.",
            ThreatAction.Warned => "Revisa el historial de FragGuard.",
            ThreatAction.Quarantined => "Movido a cuarentena.",
            ThreatAction.QuarantinePendingReboot => "Se eliminará al reiniciar (estaba en uso).",
            ThreatAction.QuarantineFailed => "¡No se pudo aislar! Revísalo en FragGuard.",
            _ => "Revísalo antes de abrirlo."
        };
        Show(title, $"{file}\n{d.PrimaryThreatName} · {action}", critical ? NotificationIcon.Error : NotificationIcon.Warning);
    }

    public void NotifyCheat(CheatWarningDto w)
    {
        string file = System.IO.Path.GetFileName(w.Path);
        Show(w.Origin == "Process" ? "Posible cheat en ejecución" : "Archivo con nombre de cheat",
            $"{file}\nPuede ser malware que roba cuentas y provocar baneos. Ábrelo en FragGuard para cerrarlo.",
            NotificationIcon.Warning);
    }

    public void NotifyScanCompleted(ScanSummaryDto s)
    {
        if (Silenced || s.Kind == ScanKind.Realtime)
            return;
        Show("Escaneo terminado",
            s.ThreatsFound > 0 ? $"{s.ThreatsFound} amenaza(s) en {s.FilesScanned:N0} archivos." : $"Sin amenazas en {s.FilesScanned:N0} archivos.",
            s.ThreatsFound > 0 ? NotificationIcon.Warning : NotificationIcon.Info);
    }

    public void Show(string title, string message, NotificationIcon icon = NotificationIcon.Info)
    {
        Application.Current.Dispatcher.BeginInvoke(() =>
        {
            try { _icon.ShowNotification(title, message, icon); }
            catch { /* el shell puede no estar disponible (p. ej. al cerrar sesión) */ }
        });
    }

    internal static string NotificationTitle(ThreatAction action, bool critical) => action switch
    {
        ThreatAction.ProcessTerminated or ThreatAction.Quarantined => "Amenaza bloqueada",
        ThreatAction.QuarantinePendingReboot => "Reinicio pendiente",
        _ => critical ? "Alerta de seguridad" : "Actividad sospechosa"
    };

    public void Dispose()
    {
        _disposed = true;
        _retry.Stop();
        _vm.PropertyChanged -= OnChanged;
        try { _icon.Dispose(); } catch (InvalidOperationException) { }
    }
}
