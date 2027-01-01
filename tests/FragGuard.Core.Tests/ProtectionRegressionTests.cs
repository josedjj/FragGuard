using FragGuard.Service.GameMode;
using FragGuard.Service.Protection;
using FragGuard.Shared.Models;
using FragGuard.UI.Infrastructure;

namespace FragGuard.Core.Tests;

public class ProtectionRegressionTests
{
    [Fact]
    public void RiotLauncherIsNotAGameWithLegacySettings()
    {
        var settings = new FragGuardSettings();
        settings.LauncherHelperProcesses.Clear();
        Assert.Null(GameModeService.DetectGame([new(1, 0, "RiotClientServices.exe"), new(2, 1, "RIOT CLIENT.EXE")], settings));
        Assert.NotNull(GameModeService.DetectGame([new(1, 0, "RiotClientServices.exe"), new(2, 1, "League of Legends.exe")], settings));
        Assert.NotNull(GameModeService.DetectGame([new(1, 0, "steam.exe"), new(2, 1, "OtherGame.exe")], settings));
    }

    [Fact]
    public void OnlyFileDataReadsMatch()
    {
        const string root = @"C:\config";
        Assert.False(AccountProtectionService.MatchesRead(root, true, root, 1));
        Assert.False(AccountProtectionService.MatchesRead(root, true, root + @"Old\data", 1));
        Assert.False(AccountProtectionService.MatchesRead(root, true, root + @"\data", 128));
        Assert.True(AccountProtectionService.MatchesRead(root, true, root + @"\data", 129));
        Assert.False(AccountProtectionService.MatchesRead(root, false, root + "2", 1));
        Assert.True(AccountProtectionService.MatchesRead(root, false, root, 1));
        var tmp = new DirectoryInfo(Path.GetTempPath());
        Assert.False(AccountProtectionService.MatchesRead(tmp.Parent!.FullName, true, tmp.FullName, 1));
    }

    [Fact]
    public void BurstRequiresDistinctRecentPaths()
    {
        var window = new RansomwareShield.RenameWindow();
        var now = DateTime.UtcNow;
        for (int i = 0; i < 100; i++) Assert.False(window.Record(i % 2 == 0 ? "a" : "A", now));
        for (int i = 0; i < 23; i++) Assert.False(window.Record(i.ToString(), now));
        Assert.True(window.Record("last", now.AddSeconds(9)));
        Assert.False(window.Record("next", now.AddSeconds(11)));
        Assert.False(RansomwareShield.IsExtensionChange("a.TMP", "a.pdf"));
        Assert.True(RansomwareShield.IsExtensionChange("a.pdf", "a.pdf.locked"));
    }

    [Fact]
    public void WarningIsNotReportedAsBlocked()
    {
        Assert.Equal("Alerta de seguridad", TrayService.NotificationTitle(ThreatAction.Warned, true));
        Assert.Equal("Amenaza bloqueada", TrayService.NotificationTitle(ThreatAction.ProcessTerminated, true));
    }
}
