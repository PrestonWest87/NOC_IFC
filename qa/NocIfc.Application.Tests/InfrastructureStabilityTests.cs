using System.IO.Compression;
using System.Security;
using System.Text;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Reporting;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Reporting;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class InfrastructureStabilityTests
{
    private static readonly TimeZoneInfo Central = SchedulerScheduleClock.CentralTimeZone;

    [Fact]
    public void ParsesEachMetricSheetFromTheSolarWindsExport()
    {
        using var workbook = Workbook(
            ["Custom Table for SWF Stability from Last 24 Hours", null, "Timestamp|Availability", "12/27/2026 4:00 PM|99.64 %", "12/27/2026 8:00 AM|100.00 %"],
            ["Custom Table for G&T Stability from Last 24 Hours", null, "Timestamp|Availability|Average Response Time|% Packet Loss|Percent Down",
                "12/28/2026 8:00 AM|98.5 %|43.5|0.04 %|1.5 %", "12/28/2026 9:00 AM|99 %||0.00 %|0.00 %"]);

        var samples = InfrastructureStabilityWorkbook.Parse(workbook, Central);

        Assert.Equal(
            [
                new InfrastructureStabilitySample("swf", new DateTime(2026, 12, 27, 22, 0, 0, DateTimeKind.Utc), 99.64),
                new InfrastructureStabilitySample("swf", new DateTime(2026, 12, 27, 14, 0, 0, DateTimeKind.Utc), 100),
                new InfrastructureStabilitySample("gt", new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc), 98.5, 43.5, 0.04, 1.5),
                new InfrastructureStabilitySample("gt", new DateTime(2026, 12, 28, 15, 0, 0, DateTimeKind.Utc), 99, null, 0, 0),
            ],
            samples);
    }

    [Theory]
    [InlineData("Custom Table for Fleet Stability", "12/27/2026 4:00 PM", "99 %", "Unrecognized report table")]
    [InlineData("Custom Table for SWF Stability", "yesterday", "99 %", "unreadable timestamp")]
    [InlineData("Custom Table for SWF Stability", "12/27/2026 4:00 PM", "101 %", "Availability value \"101 %\" that is out of range")]
    [InlineData("Custom Table for SWF Stability", "12/27/2026 4:00 PM", "99 %|-3", "Average Response Time value \"-3\"")]
    public void RejectsUnknownTablesAndBadValues(string title, string timestamp, string availability, string message)
    {
        using var workbook = Workbook([title, "Timestamp|Availability|Average Response Time", $"{timestamp}|{availability}"]);

        var error = Assert.Throws<ArgumentException>(() => InfrastructureStabilityWorkbook.Parse(workbook, Central));

        Assert.Contains(message, error.Message);
    }

    [Fact]
    public void RejectsFilesThatAreNotWorkbooks()
    {
        using var notZip = new MemoryStream(Encoding.UTF8.GetBytes("Timestamp,Availability"));

        Assert.Contains("not an Excel", Assert.Throws<ArgumentException>(() => InfrastructureStabilityWorkbook.Parse(notZip, Central)).Message);
    }

    [Fact]
    public async Task CurrentIsTheLast24HoursAndHistoryAveragesCentralDays()
    {
        var latest = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc); // 8 AM Central
        var store = new MemoryStore(
        [
            new("swf", latest, 98, 40, 0.5),
            new("swf", latest.AddHours(-23), 100, 20),
            new("swf", latest.AddHours(-24), 50), // outside the 24 hours ending at the newest sample
            new("swf", latest.AddDays(-40), 10), // outside the 30-day history
        ]);

        var metrics = await new InfrastructureStabilityCommands(store).GetAsync(latest.AddHours(1), CancellationToken.None);

        var swf = Assert.Single(metrics);
        Assert.Equal(("swf", new InfrastructureStabilityValues(99, 30, 0.5, null), latest), (swf.Id, swf.Current, swf.LatestUtc));
        Assert.Equal(
            [
                new InfrastructureStabilityDay(new DateOnly(2026, 12, 27), new(75, 20, null, null)),
                new InfrastructureStabilityDay(new DateOnly(2026, 12, 28), new(98, 40, 0.5, null)),
            ],
            swf.Daily);
    }

    [Fact]
    public async Task StoreReplacesAReimportedHourAndKeepsOthers()
    {
        var path = Path.Combine(Path.GetTempPath(), $"noc-ifc-stability-{Guid.NewGuid():N}.db");
        try
        {
            DatabaseMigrator.Migrate(path);
            var store = new SqliteInfrastructureStabilityStore(new SqliteConnectionFactory($"sqlite:///{path}"));
            var hour = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc);

            await store.UpsertAsync([new("swf", hour, 90, 12), new("gt", hour, 100, 43.5, 0.04, 0)], CancellationToken.None);
            await store.UpsertAsync([new("swf", hour, 95), new("swf", hour.AddHours(1), 99)], CancellationToken.None);

            Assert.Equal(
                [new InfrastructureStabilitySample("swf", hour, 95), new InfrastructureStabilitySample("gt", hour, 100, 43.5, 0.04, 0), new InfrastructureStabilitySample("swf", hour.AddHours(1), 99)],
                (await store.GetSinceAsync(hour.AddDays(-1), CancellationToken.None)).OrderBy(sample => sample.SampledAtUtc).ThenByDescending(sample => sample.Metric));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(path);
        }
    }

    [Fact]
    public async Task BriefSendsCentralTimeHourlyFactsAndReportsModelFailures()
    {
        var latest = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc);
        var store = new MemoryStore([
            new("swf", latest.AddHours(-1), 100),
            new("swf", latest, 99.6236),
            new("gt", latest, 100, 44.5312, 0.05, 0),
        ]);
        var stability = new InfrastructureStabilityCommands(store);
        var settings = new AiSmtpSettings("http://llm", "openai_compatible", false, "model", true, 8192, null, null, null, null, null, null, false);

        var llm = new StubLlm("## Bottom Line\nStable.");
        var result = await new InfrastructureStabilityBriefCommands(stability, store, new StubAiSettings(settings), llm).GenerateAsync(latest, CancellationToken.None);

        Assert.Equal("## Bottom Line\nStable.", result.Brief);
        var facts = llm.Facts!;
        Assert.Contains("## Statewide Fiber (SWF)", facts);
        Assert.Contains("- Dec 28 8:00 AM: 99.62% | not reported | not reported | not reported", facts);
        Assert.Contains("- Dec 28 8:00 AM: 100.00% | 44.53 ms | 0.05% | 0.00%", facts);
        Assert.Contains("No data imported in the last 30 days for: Data Center, Network Backbone.", facts);

        var failed = await new InfrastructureStabilityBriefCommands(stability, store, new StubAiSettings(settings), new StubLlm(null)).GenerateAsync(latest, CancellationToken.None);
        Assert.True(failed.ModelFailed);
        var disabled = await new InfrastructureStabilityBriefCommands(stability, store, new StubAiSettings(settings with { IsActive = false }), llm).GenerateAsync(latest, CancellationToken.None);
        Assert.Equal((null, "AI is currently disabled in settings.", false), (disabled.Brief, disabled.Error, disabled.ModelFailed));
    }

    private sealed class StubAiSettings(AiSmtpSettings settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(settings);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm(string? response) : ILlmChatCompletionClient
    {
        public string? Facts { get; private set; }

        public Task<LlmChatCompletionResult> CompleteAsync(LlmProviderSettings settings, IReadOnlyList<LlmChatMessage> messages, double temperature, int maxTokens, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Facts = messages[^1].Content;
            return Task.FromResult(response is null ? new LlmChatCompletionResult(false, null, "offline") : new LlmChatCompletionResult(true, response, null));
        }
    }

    /// <summary>A minimal .xlsx: one worksheet per array, one row per string ("|" separates cells; null is a blank row), all inline strings.</summary>
    private static MemoryStream Workbook(params string?[][] sheets)
    {
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (var index = 0; index < sheets.Length; index++)
            {
                var rows = sheets[index].Select((row, number) => row is null ? "" :
                    $"<row r=\"{number + 1}\">" + string.Concat(row.Split('|').Select((cell, column) =>
                        $"<c r=\"{(char)('A' + column)}{number + 1}\" t=\"inlineStr\"><is><t>{SecurityElement.Escape(cell)}</t></is></c>")) + "</row>");
                using var writer = new StreamWriter(archive.CreateEntry($"xl/worksheets/sheet{index + 1}.xml").Open());
                writer.Write($"<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{string.Concat(rows)}</sheetData></worksheet>");
            }
        }
        stream.Position = 0;
        return stream;
    }

    private sealed class MemoryStore(IReadOnlyList<InfrastructureStabilitySample> samples) : IInfrastructureStabilityStore
    {
        public Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> imported, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<IReadOnlyList<InfrastructureStabilitySample>> GetSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<InfrastructureStabilitySample>>(samples.Where(sample => sample.SampledAtUtc >= sinceUtc).ToArray());
    }
}
