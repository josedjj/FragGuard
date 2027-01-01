using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Security.AccessControl;
using System.Security.Principal;
using FragGuard.Core.Configuration;
using FragGuard.Core.Games;
using FragGuard.Core.Scanning;
using FragGuard.Core.Security;
using FragGuard.Service.Infrastructure;
using FragGuard.Shared.Models;

namespace FragGuard.Service.Protection;

/// <summary>
/// Protección de cuentas gamer con la AUDITORÍA nativa de Windows (sin drivers):
///
///  1. Se activa la subcategoría de auditoría "Sistema de archivos" (solo éxitos).
///  2. Se pone una regla de auditoría (SACL) en los archivos más robados por los infostealers:
///       - Tokens de Discord:  %APPDATA%\discord*\Local Storage\leveldb
///       - Sesión de Steam:    Steam\config (loginusers.vdf, config.vdf) y Steam\ssfn*
///  3. Windows escribe el evento 4663 en el registro de Seguridad cada vez que ALGUIEN lee esos archivos,
///     con la ruta del proceso. FragGuard lo lee en tiempo real y avisa si el lector no es Discord/Steam,
///     el propio sistema (Defender, Explorer) o FragGuard.
///
/// Es una DETECCIÓN (el acceso ya ocurrió), pero llega en ~1 s: da tiempo a detener el proceso antes de que
/// envíe los datos, y sobre todo te avisa para que cierres sesión en Discord/Steam (invalida el token robado).
/// Al desactivarlo se quitan las reglas y se restaura la configuración de auditoría original.
/// </summary>
public sealed class AccountProtectionService : BackgroundService
{
    /// <summary>
    /// Subcategoría de auditoría "Sistema de archivos" (Object Access → File System).
    /// Verificado con AuditEnumerateSubCategories + AuditLookupSubCategoryName en Windows 11.
    /// </summary>
    private static readonly Guid FileSystemAuditGuid = new("0CCE921D-69AE-11D9-BED3-505054503030");

    private readonly SettingsStore _settings;
    private readonly FragGuardPaths _paths;
    private readonly ThreatResponder _responder;
    private readonly ILogger<AccountProtectionService> _logger;

    private volatile (string Path, string Label, bool IsDirectory)[] _targets = [];
    private readonly ConcurrentDictionary<string, DateTime> _recentAlerts = new();
    private EventLogWatcher? _watcher;

    public AccountProtectionService(SettingsStore settings, FragGuardPaths paths, ThreatResponder responder, ILogger<AccountProtectionService> logger)
    {
        _settings = settings;
        _paths = paths;
        _responder = responder;
        _logger = logger;
    }

    public bool IsActive { get; private set; }
    public List<string> TargetLabels => _targets.Select(t => t.Label).Distinct().ToList();
    public string? LastError { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                bool enabled = _settings.Current.AccountProtectionEnabled;
                if (enabled && !IsActive) Activate();
                else if (!enabled && IsActive) Deactivate();
                else if (enabled && IsActive) RefreshTargets(); // Discord/Steam instalados después
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                _logger.LogWarning(ex, "Error en la protección de cuentas");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
        _watcher?.Dispose();
    }

    // ---------------- Activación ----------------

    private void Activate()
    {
        if (!NativeMethods.EnablePrivilege("SeSecurityPrivilege"))
        {
            LastError = "Sin privilegio de auditoría (¿el servicio no se ejecuta como SYSTEM?).";
            _logger.LogWarning("Protección de cuentas no disponible: {Error}", LastError);
            return;
        }

        uint? original = NativeMethods.QueryAuditPolicy(FileSystemAuditGuid);
        if (original is null)
        {
            LastError = $"No se pudo leer la política de auditoría (error {System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).";
            _logger.LogWarning("Protección de cuentas no disponible: {Error}", LastError);
            return;
        }
        SaveOriginalAuditSetting(original.Value);

        // Añadimos "éxito" a lo que hubiera (sin quitar "error" si ya estaba activo).
        uint wanted = (original.Value & NativeMethods.POLICY_AUDIT_EVENT_FAILURE) | NativeMethods.POLICY_AUDIT_EVENT_SUCCESS;
        int err = NativeMethods.SetAuditPolicy(FileSystemAuditGuid, wanted);
        if (err != 0)
        {
            LastError = $"No se pudo activar la auditoría del sistema de archivos (error {err}).";
            _logger.LogWarning("Protección de cuentas no disponible: {Error}", LastError);
            return;
        }

        RefreshTargets();
        StartWatcher();
        IsActive = true;
        LastError = null;
        _logger.LogInformation("Protección de cuentas activa: {Targets}", string.Join(", ", TargetLabels));
    }

    private void Deactivate()
    {
        _watcher?.Dispose();
        _watcher = null;
        foreach (var (path, _, isDir) in _targets)
            SetAuditRule(path, isDir, add: false, _logger);
        _targets = [];
        RestoreOriginalAuditSetting(_paths, _logger);
        IsActive = false;
        _logger.LogInformation("Protección de cuentas desactivada y auditoría restaurada");
    }

    /// <summary>
    /// Desinstalación (con el servicio ya detenido): quita las reglas de auditoría de Discord/Steam y devuelve la
    /// política de auditoría del sistema de archivos a como estaba antes de FragGuard.
    /// </summary>
    public static void CleanupForUninstall(FragGuardPaths paths, ILogger logger)
    {
        if (!NativeMethods.EnablePrivilege("SeSecurityPrivilege"))
        {
            logger.LogWarning("Sin privilegio de auditoría: no se pueden quitar las reglas de auditoría");
            return;
        }
        int removed = DiscoverTargets().Count(t => SetAuditRule(t.Path, t.IsDirectory, add: false, logger));
        RestoreOriginalAuditSetting(paths, logger);
        logger.LogInformation("Protección de cuentas: {Count} reglas de auditoría quitadas y política restaurada", removed);
    }

    private void RefreshTargets()
    {
        foreach (var (path, label, isDir) in DiscoverTargets())
        {
            if (_targets.Any(t => t.Path.Equals(path, StringComparison.OrdinalIgnoreCase)))
                continue;
            if (SetAuditRule(path, isDir, add: true, _logger))
                _targets = [.. _targets, (path, label, isDir)];
        }
    }

    private static IEnumerable<(string Path, string Label, bool IsDirectory)> DiscoverTargets()
    {
        foreach (var profile in ScanTargets.GetUserProfiles())
        {
            string roaming = Path.Combine(profile.ProfilePath, "AppData", "Roaming");
            foreach (var (folder, label) in new[] { ("discord", "Discord"), ("discordptb", "Discord PTB"), ("discordcanary", "Discord Canary"), ("Lightcord", "Lightcord") })
            {
                string leveldb = Path.Combine(roaming, folder, "Local Storage", "leveldb");
                if (Directory.Exists(leveldb))
                    yield return (leveldb, label, true);
            }
        }

        if (SteamGames.FindSteamPath() is { } steam)
        {
            string config = Path.Combine(steam, "config");
            if (Directory.Exists(config))
                yield return (config, "Steam", true);
            foreach (var ssfn in Directory.EnumerateFiles(steam, "ssfn*"))
                yield return (ssfn, "Steam", false);
        }
    }

    /// <summary>Añade o quita una regla SACL "Todos: leer datos (éxito)" en el archivo/carpeta.</summary>
    private static bool SetAuditRule(string path, bool isDirectory, bool add, ILogger logger)
    {
        try
        {
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var rule = new FileSystemAuditRule(everyone, FileSystemRights.ReadData,
                isDirectory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None,
                PropagationFlags.None, AuditFlags.Success);

            if (isDirectory)
            {
                var di = new DirectoryInfo(path);
                var sec = di.GetAccessControl(AccessControlSections.Audit);
                if (add) sec.AddAuditRule(rule); else sec.RemoveAuditRuleSpecific(rule);
                di.SetAccessControl(sec);
            }
            else
            {
                var fi = new FileInfo(path);
                var sec = fi.GetAccessControl(AccessControlSections.Audit);
                if (add) sec.AddAuditRule(rule); else sec.RemoveAuditRuleSpecific(rule);
                fi.SetAccessControl(sec);
            }
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException or InvalidOperationException)
        {
            logger.LogDebug("No se pudo {Action} la auditoría en {Path}: {Error}", add ? "poner" : "quitar", path, ex.Message);
            return false;
        }
    }

    // En 4663, 0x1 significa ReadData para archivos y ListDirectory para carpetas.
    internal static bool MatchesRead(string root, bool directory, string path, uint mask)
    {
        if ((mask & 1) == 0) return false;
        if (!directory) return path.Equals(root, StringComparison.OrdinalIgnoreCase);
        return path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            && !Directory.Exists(path);
    }

    // ---------------- Eventos 4663 ----------------

    private void StartWatcher()
    {
        var query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4663)]]");
        _watcher = new EventLogWatcher(query);
        _watcher.EventRecordWritten += (_, e) =>
        {
            try { if (e.EventRecord is { } r) using (r) Handle(r); }
            catch (Exception ex) { _logger.LogDebug(ex, "Error procesando un evento de auditoría"); }
        };
        _watcher.Enabled = true;
    }

    private void Handle(EventRecord record)
    {
        // Campos del 4663: [6] ObjectName, [10] ProcessId, [11] ProcessName
        var fields = record.Properties;
        if (fields.Count < 12)
            return;
        string objectName = fields[6].Value?.ToString() ?? "";
        string processName = fields[11].Value?.ToString() ?? "";
        uint pid = fields[10].Value switch
        {
            ulong u => (uint)u,
            long l => (uint)l,
            uint u32 => u32,
            _ => 0
        };

        uint mask = fields[9].Value is string hex && hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToUInt32(hex, 16) : Convert.ToUInt32(fields[9].Value);
        if ((mask & 1) == 0) return;
        var target = _targets.FirstOrDefault(t => MatchesRead(t.Path, t.IsDirectory, objectName, mask));
        if (target.Path is null || IsAllowedReader(processName, target.Label))
            return;

        // Un aviso por proceso y objetivo cada 10 minutos (un robo genera decenas de lecturas).
        string key = $"{pid}|{target.Label}";
        if (_recentAlerts.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(10))
            return;
        _recentAlerts[key] = DateTime.UtcNow;

        string exe = Path.GetFileName(processName);
        bool killed = false;
        // Si el lector es un intérprete o un ejecutable no confiable en una carpeta de usuario, lo detenemos.
        if (pid > 4 && (IsScriptHost(exe) || (!ProcessGuard.IsTrustedImage(processName) && ProcessGuard.IsUserWritableLocation(processName))))
            killed = ProcessGuard.TryKill(pid, exe, _logger);

        string what = $"un archivo protegido de {target.Label} ({Path.GetFileName(objectName)})";
        _logger.LogCritical("Acceso sospechoso a {What}: {Process} (PID {Pid})", what, processName, pid);
        _responder.Report(new DetectionDto
        {
            ScanKind = ScanKind.Realtime,
            FilePath = processName,
            Verdict = FileVerdict.Malicious,
            Action = killed ? ThreatAction.ProcessTerminated : ThreatAction.Warned,
            DetectedUtc = DateTime.UtcNow,
            Threats = new List<ThreatInfo>
            {
                new()
                {
                    Name = target.Label.StartsWith("Discord", StringComparison.OrdinalIgnoreCase) ? "FG.Account.DiscordTokenAccess" : "FG.Account.SteamSessionAccess",
                    Category = "Robo de cuentas",
                    Severity = ThreatSeverity.Critical,
                    Source = DetectionSource.Behavior,
                    Description = $"{exe} ha leído {what}. Esto por sí solo no confirma un robo de sesión. Si no lo esperabas: cierra sesión en {(target.Label.StartsWith("Discord") ? "Discord (Ajustes → Cerrar sesión)" : "Steam (Ajustes → Seguridad → Desautorizar otros dispositivos)")} y cambia la contraseña."
                }
            }
        });
    }

    private static bool IsScriptHost(string exe) =>
        exe.ToLowerInvariant() is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "python.exe" or "pythonw.exe" or "node.exe"
            or "wscript.exe" or "cscript.exe" or "mshta.exe" or "rundll32.exe";

    /// <summary>Quién puede leer esos archivos sin levantar sospechas.</summary>
    private static bool IsAllowedReader(string processPath, string label)
    {
        string exe = Path.GetFileName(processPath);
        // El propio FragGuard (escaneos), Defender y el Explorador.
        if (exe.Equals("FragGuard.Service.exe", StringComparison.OrdinalIgnoreCase) ||
            exe.ToLowerInvariant() is "msmpeng.exe" or "mpcopyaccelerator.exe" or "nissrv.exe" or "mpdefendercoreservice.exe" or "explorer.exe" or "searchprotocolhost.exe" or "searchindexer.exe")
            return true;

        if (label.StartsWith("Discord", StringComparison.OrdinalIgnoreCase) || label == "Lightcord")
            return exe.StartsWith("Discord", StringComparison.OrdinalIgnoreCase) || exe.StartsWith("Lightcord", StringComparison.OrdinalIgnoreCase)
                   ? IsSignedBy(processPath, "Discord Inc.") || label == "Lightcord"
                   : false;

        // Steam: sus propios procesos firmados por Valve.
        return exe.ToLowerInvariant() is "steam.exe" or "gameoverlayui64.exe" or "gameoverlayui.exe" or "steamwebhelper.exe" or "steamservice.exe" or "steamerrorreporter.exe" or "steamerrorreporter64.exe" or "steamsysinfo.exe"
               && IsSignedBy(processPath, "Valve");
    }

    private static bool IsSignedBy(string path, string publisherStartsWith)
    {
        var sig = Authenticode.Verify(path);
        return sig.IsValid && sig.Publisher is not null && sig.Publisher.StartsWith(publisherStartsWith, StringComparison.OrdinalIgnoreCase);
    }

    // ---------------- Política de auditoría original ----------------

    private static string OriginalSettingPath(FragGuardPaths paths) => Path.Combine(paths.DataRoot, "audit-filesystem-original.txt");

    /// <summary>Guarda el valor ORIGINAL (numérico, sin depender del idioma) para restaurarlo al desactivar.</summary>
    private void SaveOriginalAuditSetting(uint original)
    {
        string file = OriginalSettingPath(_paths);
        if (File.Exists(file))
            return; // ya guardado en una activación anterior: ese es el original de verdad
        File.WriteAllText(file, original.ToString());
    }

    private static void RestoreOriginalAuditSetting(FragGuardPaths paths, ILogger logger)
    {
        string file = OriginalSettingPath(paths);
        if (!File.Exists(file))
            return;
        if (uint.TryParse(File.ReadAllText(file).Trim(), out uint original))
        {
            // 0 = "sin configurar": se restaura como "sin auditoría".
            uint value = original == 0 ? NativeMethods.POLICY_AUDIT_EVENT_NONE : original;
            int err = NativeMethods.SetAuditPolicy(FileSystemAuditGuid, value);
            if (err != 0)
            {
                logger.LogWarning("No se pudo restaurar la auditoría original (error {Error})", err);
                return; // se conserva el archivo para reintentarlo
            }
        }
        File.Delete(file);
    }
}
