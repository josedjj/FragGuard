using FragGuard.Core.Scanning;
using FragGuard.Shared.Models;

namespace FragGuard.Core.Tests;

/// <summary>Los omitidos se cuentan por motivo y la muestra de rutas para la UI está acotada.</summary>
public class SkipReasonTests
{
    [Fact]
    public void SkippedFiles_AreCountedByReason_MostFrequentFirst()
    {
        var job = new ScanJob(ScanKind.Custom, new[] { @"C:\x" }, onlyInterestingExtensions: false);
        job.CountSkipped(SkipReason.TooLarge, @"C:\x\juego.pak", 900L * 1024 * 1024);
        job.CountSkipped(SkipReason.Locked, @"C:\x\a.db", 10);
        job.CountSkipped(SkipReason.Locked, @"C:\x\b.db", 20);
        job.CountSkipped(SkipReason.ReadError, @"C:\x\c.exe", 30);

        var summary = job.GetSummary();

        Assert.Equal(4, summary.FilesSkipped);
        Assert.NotNull(summary.SkippedByReason);
        Assert.Equal(SkipReason.Locked, summary.SkippedByReason![0].Reason);
        Assert.Equal(2, summary.SkippedByReason[0].Count);
        Assert.Equal(3, summary.SkippedByReason.Count);
        Assert.Contains(summary.SkippedFiles!, f => f.Path.EndsWith("juego.pak") && f.Reason == SkipReason.TooLarge && f.SizeBytes == 900L * 1024 * 1024);

        // El progreso en vivo también lleva el desglose (pero no la lista de archivos).
        Assert.Equal(3, job.GetProgress().SkippedByReason!.Count);
    }

    [Fact]
    public void SkippedFilesSample_IsCapped()
    {
        var job = new ScanJob(ScanKind.Full, new[] { @"C:\" }, onlyInterestingExtensions: true);
        for (int i = 0; i < ScanSummaryDto.MaxSkippedFiles + 250; i++)
            job.CountSkipped(SkipReason.AccessDenied, $@"C:\Windows\x{i}.dll", 1);

        var summary = job.GetSummary();

        Assert.Equal(ScanSummaryDto.MaxSkippedFiles + 250, summary.FilesSkipped);
        Assert.Equal(ScanSummaryDto.MaxSkippedFiles, summary.SkippedFiles!.Count);
        Assert.Equal(ScanSummaryDto.MaxSkippedFiles + 250, summary.SkippedByReason!.Single().Count);
    }

    [Fact]
    public void NoSkippedFiles_MeansNullLists()
    {
        var job = new ScanJob(ScanKind.Quick, new[] { @"C:\x" }, onlyInterestingExtensions: true);
        var summary = job.GetSummary();
        Assert.Null(summary.SkippedByReason);
        Assert.Null(summary.SkippedFiles);
    }
}
