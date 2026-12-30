using System.IO.Compression;
using System.Security;
using System.Text;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Dashboard;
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
            ["Custom Table for SWF Stability from Last 24 Hours", null, "Timestamp|Availability|Full Name",
                "12/27/2026 4:00 PM|99.64 %|XX-Site-RT - GigabitEthernet0/0/0 \u00B7 SWF-HWY-A", "12/27/2026 8:00 AM|100.00 %|XX-Site-RT - Tunnel10"],
            ["Custom Table for G&T Stability from Last 24 Hours", null, "Caption|Timestamp|Availability|Average Response Time|% Packet Loss|Percent Down",
                "GT-SUB-01|12/28/2026 8:00 AM|98.5 %|43.5|0.04 %|1.5 %", "GT-SUB-01|12/28/2026 9:00 AM|99 %||0.00 %|0.00 %"],
            ["Custom Table for Data Center Stability from Last 24 Hours", null, "Caption|Timestamp|Availability|Average Response Time|% Packet Loss|Percent Down",
                "DC-1|12/28/2026 8:00 AM|97.25 %|31.5|0.20 %|2.75 %"],
            ["Custom Table for Network Backbone Stability from Last 24 Hours", null, "Timestamp|Availability|Full Name",
                "12/28/2026 8:00 AM|96.75 %|CORE-1 - TenGigabitEthernet1/1 · Backbone uplink"]);

        var samples = InfrastructureStabilityWorkbook.Parse(workbook, Central);

        Assert.Equal(
            [
                new InfrastructureStabilitySample("swf", new DateTime(2026, 12, 27, 22, 0, 0, DateTimeKind.Utc), 99.64, Node: "XX-Site-RT", Interface: "GigabitEthernet0/0/0", Description: "SWF-HWY-A"),
                new InfrastructureStabilitySample("swf", new DateTime(2026, 12, 27, 14, 0, 0, DateTimeKind.Utc), 100, Node: "XX-Site-RT", Interface: "Tunnel10"),
                new InfrastructureStabilitySample("gt", new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc), 98.5, 43.5, 0.04, 1.5, "GT-SUB-01"),
                new InfrastructureStabilitySample("gt", new DateTime(2026, 12, 28, 15, 0, 0, DateTimeKind.Utc), 99, null, 0, 0, "GT-SUB-01"),
                new InfrastructureStabilitySample("datacenter", new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc), 97.25, 31.5, 0.20, 2.75, "DC-1"),
                new InfrastructureStabilitySample("backbone", new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc), 96.75, Node: "CORE-1", Interface: "TenGigabitEthernet1/1", Description: "Backbone uplink"),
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
        using var workbook = Workbook([title, "Caption|Timestamp|Availability|Average Response Time", $"Node|{timestamp}|{availability}"]);

        var error = Assert.Throws<ArgumentException>(() => InfrastructureStabilityWorkbook.Parse(workbook, Central));

        Assert.Contains(message, error.Message);
    }

    [Fact]
    public void RejectsMissingDeviceNames()
    {
        using var noColumn = Workbook(["Custom Table for SWF Stability", "Timestamp|Availability", "12/27/2026 4:00 PM|99 %"]);
        using var blank = Workbook(["Custom Table for SWF Stability", "Full Name|Timestamp|Availability", "|12/27/2026 4:00 PM|99 %"]);

        Assert.Contains("no Caption or Full Name column", Assert.Throws<ArgumentException>(() => InfrastructureStabilityWorkbook.Parse(noColumn, Central)).Message);
        Assert.Contains("row 3 has no device name", Assert.Throws<ArgumentException>(() => InfrastructureStabilityWorkbook.Parse(blank, Central)).Message);
    }

    [Theory]
    [InlineData("XX-Site-RT - GigabitEthernet0/0/0 \u00B7 SWF-HWY-A", "XX-Site-RT", "GigabitEthernet0/0/0", "SWF-HWY-A")]
    [InlineData("XX-Site-RT - Gi0/1 \u00B7 To - Hut \u00B7 2", "XX-Site-RT", "Gi0/1", "To - Hut \u00B7 2")]
    [InlineData("XX-Site-RT - Tunnel10", "XX-Site-RT", "Tunnel10", "")]
    [InlineData("XX-Site-RT", "XX-Site-RT", "", "")]
    public void SplitsFullNameIntoNodeInterfaceAndDescription(string fullName, string node, string @interface, string description) =>
        Assert.Equal((node, @interface, description), InfrastructureStabilityWorkbook.SplitFullName(fullName));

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

        var lowest = new InfrastructureStabilityDeviceSummary("XX-Site-RT", "Gi0/0", "", "Hut 12", 24, 96, null, null, null, 50, latest);
        store.Devices = [lowest, lowest with { Interface = "Gi0/1", Availability = 100 }];

        var metrics = await new InfrastructureStabilityCommands(store).GetAsync(latest.AddHours(1), CancellationToken.None);

        var swf = Assert.Single(metrics);
        Assert.Equal((2, lowest), (swf.Devices, Assert.Single(swf.Lowest!)));
        Assert.Equal(("swf", new InfrastructureStabilityValues(99, 30, 0.5, null), latest), (swf.Id, swf.Current, swf.LatestUtc));
        Assert.Equal(
            [
                new InfrastructureStabilityDay(new DateOnly(2026, 12, 27), new(75, 20, null, null)),
                new InfrastructureStabilityDay(new DateOnly(2026, 12, 28), new(98, 40, 0.5, null)),
            ],
            swf.Daily);
    }

    [Fact]
    public async Task StoreKeepsDevicesOnceAveragesHoursAndReplacesReimports()
    {
        var path = Path.Combine(Path.GetTempPath(), $"noc-ifc-stability-{Guid.NewGuid():N}.db");
        try
        {
            DatabaseMigrator.Migrate(path);
            var connections = new SqliteConnectionFactory($"sqlite:///{path}");
            var store = new SqliteInfrastructureStabilityStore(connections);
            var hour = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var seed = connection.CreateCommand();
                // A metric-level row from the pre-device report, an older one past retention, and an alert that maps the node to a site.
                seed.CommandText = """
                    INSERT INTO infrastructure_stability (metric, sampled_at, availability) VALUES ('swf', '2026-12-28 14:00:00.000000', 10), ('gt', '2026-09-01 00:00:00.000000', 10);
                    INSERT INTO solarwinds_alerts (node_name, mapped_location, received_at) VALUES ('RT-1', 'Hut 12', '2026-12-28 13:00:00.000000');
                    """;
                await seed.ExecuteNonQueryAsync();
            }

            await store.UpsertAsync([new("swf", hour, 90, Node: "RT-1", Interface: "Gi0/0", Description: "old"), new("gt", hour, 100, 43.5, 0.04, 0, "GT-1")], hour.AddDays(-90), CancellationToken.None);
            await store.UpsertAsync(
                [new("swf", hour, 80, Node: "RT-1", Interface: "Gi0/0", Description: "SWF-HWY-A"), new("swf", hour, 100, Node: "RT-1", Interface: "Gi0/1"), new("swf", hour.AddHours(1), 99, Node: "RT-1", Interface: "Gi0/0")],
                hour.AddDays(-90), CancellationToken.None);

            Assert.Equal(
                [new InfrastructureStabilitySample("swf", hour, 90), new InfrastructureStabilitySample("gt", hour, 100, 43.5, 0.04, 0), new InfrastructureStabilitySample("swf", hour.AddHours(1), 99)],
                (await store.GetHourlyAveragesSinceAsync(hour.AddDays(-200), CancellationToken.None)).OrderBy(sample => sample.SampledAtUtc).ThenByDescending(sample => sample.Metric));
            Assert.Equal(
                [
                    new InfrastructureStabilityDeviceSummary("RT-1", "Gi0/0", "SWF-HWY-A", "Hut 12", 2, 89.5, null, null, null, 80, hour),
                    new InfrastructureStabilityDeviceSummary("RT-1", "Gi0/1", "", "Hut 12", 1, 100, null, null, null, 100, hour),
                ],
                await store.GetDevicesAsync("swf", hour.AddHours(-1), hour.AddHours(1), CancellationToken.None));
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var count = connection.CreateCommand();
                count.CommandText = "SELECT (SELECT count(*) FROM infrastructure_stability_devices) || '/' || (SELECT count(*) FROM infrastructure_stability)";
                Assert.Equal("3/4", await count.ExecuteScalarAsync());
            }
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
        ]) { Devices = [new("RT-1", "Gi0/0", "SWF-HWY-A", null, 24, 97.5, null, 0.25, null, 40, latest.AddHours(-3))] };
        var stability = new InfrastructureStabilityCommands(store);
        var settings = new AiSmtpSettings("http://llm", "openai_compatible", false, "model", true, 8192, null, null, null, null, null, null, false);

        var changes = new ChangeRequestCommands(new MemoryChangeStore([
            new("CRQ000000000002", "Swap SWF line card", "Scheduled", 4, latest.AddHours(2), latest.AddHours(4)),
            new("CRQ000000000001", "Patch DC hosts", "Draft", 1),
            new("CRQ000000000003", "Abandoned backbone work", "Cancelled", 5),
        ], latest.AddHours(1)));
        var limits = new LlmModelTokenLimits(50_000, 32_768, 20_480, "test provider limits");
        var llm = new StubLlm("## Bottom Line\nStable.", limits);
        var context = new StubContext(new InfrastructureContext(
            3,
            [new("Hut 12", "Fiber Hut", "P1-Critical", "COMMS_EQUIPMENT", "router", 3, 1, latest.AddHours(-6), latest.AddHours(-5), latest.AddHours(-4))],
            [new(7, "CLOSED", latest.AddHours(-7), latest.AddHours(-3), "Conway\nHut", "Searcy", "Backhoe cut")],
            [],
            [],
            [new(9, "maintenance_notice", latest.AddDays(-2), "Maintenance: Core router swap", new Dictionary<string, string>
            {
                ["site"] = "Little Rock core", ["start_time"] = "12/28/26 01:00 AM CST", ["disruption"] = "Disruptive",
                ["contact"] = "555-0100", ["operational_impact"] = "hidden legacy",
            })],
            [new(4, "Pat Analyst", "NOC", "Morning", latest.AddHours(-5), "Searcy ring alarms\nat 9:15; carrier notified." + new string('x', 900))]));
        var scope = new InfrastructureContextScope(true, true, false, true, null, ShiftLogs: true);
        var overrideSettings = settings with
        {
            LlmEnableThinking = true,
            LlmInfrastructureStabilityBriefEnableThinking = false,
        };
        var mops = new IntrusiveMopCommands(new MemoryMopStore([
            new(3, "WO-77", "Swap DC UPS batteries", "Low", new DateOnly(2026, 12, 20), "Old work", "admin", latest),
            new(2, "WO-12, WO-13", "Reroute SWF east ring", "High", new DateOnly(2026, 12, 30), "Move traffic\nto protect path", "admin", latest),
            new(1, "WO-9", "Backbone core reload", "Medium", new DateOnly(2026, 12, 28), "Reload core 2", "admin", latest),
        ]));
        var result = await new InfrastructureStabilityBriefCommands(stability, changes, mops, store, context, new StubAiSettings(overrideSettings), llm).GenerateAsync(latest, scope, CancellationToken.None);

        Assert.StartsWith("## Bottom Line\nStable.", result.Brief);
        Assert.Equal(20_480, llm.MaxTokens);
        Assert.False(llm.Settings?.EnableThinking);
        Assert.Equal((latest.AddHours(-24), latest), (context.From, context.To));
        var facts = string.Join("\n", llm.Requests.Select(request => request.User));
        Assert.Contains("## Statewide Fiber (SWF)", facts);
        Assert.Contains("- Dec 28 8:00 AM: availability 99.62%", facts);
        Assert.Contains("- Dec 28 8:00 AM: availability 100.00%; response time 44.53 ms; packet loss 0.05%; percent down 0.00%", facts);
        Assert.DoesNotContain("not reported", facts);
        Assert.Contains("No stability data imported in the last 30 days for: Data Center, Network Backbone.", facts);
        Assert.Contains("Devices reporting in the window: 1\n", facts);
        Assert.Contains("- RT-1 Gi0/0 (SWF-HWY-A) | site unmapped | 24-hour availability 97.50%; lowest availability 40.00% at Dec 28 5:00 AM; 24-hour packet loss 0.25%\n", facts);
        Assert.DoesNotContain("CRQ000000000003", facts);
        Assert.Contains("2 change requests: 1 High (Risk Level 4-5), 0 Medium (Risk Level 3), 1 Low (Risk Level 1-2).", facts);
        Assert.True(facts.IndexOf("- CRQ000000000002 | High (Risk Level 4) | Scheduled | Dec 28 10:00 AM to Dec 28 12:00 PM (upcoming) | Swap SWF line card", StringComparison.Ordinal)
            < facts.IndexOf("- CRQ000000000001 | Low (Risk Level 1) | Draft | no window | Patch DC hosts", StringComparison.Ordinal));
        Assert.Contains("## Intrusive MOPs (dated Dec 20 onward; today is Dec 28)\n3 MOPs: 1 High, 1 Medium, 1 Low.", facts);
        Assert.True(facts.IndexOf("- MOP #2 | High | Wed Dec 30 (upcoming) | WO-12, WO-13 | Reroute SWF east ring | Move traffic to protect path", StringComparison.Ordinal)
            < facts.IndexOf("- MOP #1 | Medium | Mon Dec 28 (today) | WO-9 | Backbone core reload | Reload core 2", StringComparison.Ordinal));
        Assert.Contains("- MOP #3 | Low | Sun Dec 20 (before the window) | WO-77", facts);
        Assert.Contains("## Correlating events (Dec 27 8:00 AM to Dec 28 8:00 AM, the stability window)", facts);
        Assert.Contains("- Hut 12 (Fiber Hut, P1-Critical) | category COMMS_EQUIPMENT | devices: router | 3 alerts, 1 unresolved | received Dec 28 2:00 AM to Dec 28 3:00 AM, last resolved Dec 28 4:00 AM", facts);
        Assert.Contains("- Incident #7 (CLOSED) | started Dec 28 1:00 AM, closed Dec 28 5:00 AM | A: Conway Hut | Z: Searcy | closure reason: Backhoe cut", facts);
        Assert.Contains("### Sites under maintenance now (the flag has no history, so it may not cover the whole window)\nNone.", facts);
        Assert.Contains("Not included: the requester cannot view Regional Grid weather alerts.", facts);
        Assert.Contains("(corroboration only; never mention in the brief)\n- Dec 28 3:00 AM | Morning shift | NOC | Searcy ring alarms at 9:15; carrier notified.xxx", facts);
        Assert.DoesNotContain("Log #", facts);
        Assert.DoesNotContain("Pat Analyst", facts);
        Assert.DoesNotContain("Shift Log Comparison", llm.System);
        Assert.Contains("Never mention, quote, paraphrase, count, or cite shift logs", llm.System);
        PlainLanguagePromptAssertions.AssertApplied(llm.System!);
        var noLogs = new InfrastructureContext(0, [], [], [], [], [], []);
        Assert.DoesNotContain("hift log", InfrastructureStabilityBriefCommands.BuildContextFacts(noLogs, scope, latest.AddHours(-24), latest));
        Assert.DoesNotContain("hift log", InfrastructureStabilityBriefCommands.BuildContextFacts(noLogs, scope with { ShiftLogs = false }, latest.AddHours(-24), latest));
        Assert.DoesNotContain(new string('x', InfrastructureStabilityBriefCommands.MaxShiftLogCharacters), facts);
        Assert.Contains("- Maintenance Notification #9 | sent Dec 26 8:00 AM | Maintenance: Core router swap | Site / service: Little Rock core | Maintenance start: 12/28/26 01:00 AM CST | Disruption: Disruptive\n", facts);

        var inheritedLlm = new StubLlm("## Bottom Line\nStable.", limits);
        await new InfrastructureStabilityBriefCommands(
            stability,
            changes,
            mops,
            store,
            context,
            new StubAiSettings(settings with { LlmEnableThinking = true }),
            inheritedLlm).GenerateAsync(latest, scope, CancellationToken.None);
        Assert.True(inheritedLlm.Settings?.EnableThinking);

        var failed = await new InfrastructureStabilityBriefCommands(stability, changes, mops, store, context, new StubAiSettings(settings), new StubLlm(null)).GenerateAsync(latest, scope, CancellationToken.None);
        Assert.True(failed.ModelFailed);
        var disabled = await new InfrastructureStabilityBriefCommands(stability, changes, mops, store, context, new StubAiSettings(settings with { IsActive = false }), llm).GenerateAsync(latest, scope, CancellationToken.None);
        Assert.Equal((null, "AI is currently disabled in settings.", false), (disabled.Brief, disabled.Error, disabled.ModelFailed));
    }


    [Fact]
    public async Task BriefSendsAllAreasToSynthesisAndReplacesIncompleteOrDataDumpAssessments()
    {
        var latest = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc);
        var store = new MemoryStore([
            new("swf", latest, 99),
            new("gt", latest, 92, 40, 0.15, 2),
            new("datacenter", latest, 79, null, 0.25, null),
            new("backbone", latest, 94, 30, null, null),
        ]);
        var settings = new AiSmtpSettings(
            "http://llm", "openai_compatible", false, "model", true, 8192,
            null, null, null, null, null, null, false);
        var llm = new StubLlm("""
            ## Bottom Line
            Overall stability requires operational review.
            ## Area Assessment
            ### Network Backbone
            Dec 28 2:00 PM: 94.00% | 30.00 ms | 0.02% | 0.00%
            Only backbone data was assessed.
            ## Likely Contributors
            No correlating events were returned.
            """);
        var commands = new InfrastructureStabilityBriefCommands(
            new InfrastructureStabilityCommands(store),
            new ChangeRequestCommands(new MemoryChangeStore([], null)),
            new IntrusiveMopCommands(new MemoryMopStore([])),
            store,
            new StubContext(new InfrastructureContext(0, [], [], [], [], [], [])),
            new StubAiSettings(settings),
            llm);

        var result = await commands.GenerateAsync(
            latest,
            new InfrastructureContextScope(false, false, false, false, null),
            CancellationToken.None);

        Assert.True(result.Brief is not null, result.Error);
        Assert.DoesNotContain("Only backbone data was assessed.", result.Brief);
        Assert.Contains("### Statewide Fiber (SWF)", result.Brief);
        Assert.Contains("### Generation & Transmission (G&T)", result.Brief);
        Assert.Contains("### Data Center", result.Brief);
        Assert.Contains("### Network Backbone", result.Brief);
        Assert.Contains("Overall availability assessment: Stable.", result.Brief);
        Assert.Contains("Overall availability assessment: Degraded.", result.Brief);
        Assert.Contains("Overall availability assessment: Unstable.", result.Brief);
        Assert.DoesNotContain("Dec 28 2:00 PM", result.Brief);
        Assert.DoesNotContain("94.00%", result.Brief);
        Assert.DoesNotContain("30.00 ms", result.Brief);
        Assert.DoesNotContain("24-hour averages:", result.Brief);
        Assert.DoesNotContain("not reported", result.Brief);

        var finalPrompt = llm.Requests[^1].User;
        Assert.Contains("do not expose exact metric", llm.System);
        Assert.Contains("INFRASTRUCTURE_STABILITY_SOURCE_DATA", finalPrompt);
        Assert.Contains("## Statewide Fiber (SWF)", finalPrompt);
        Assert.Contains("## Generation & Transmission (G&T)", finalPrompt);
        Assert.Contains("## Data Center", finalPrompt);
        Assert.Contains("## Network Backbone", finalPrompt);
        Assert.Contains("24-hour averages: availability 99.00%", finalPrompt);
        Assert.Contains("24-hour averages: availability 92.00%; response time 40.00 ms; packet loss 0.15%; percent down 2.00%", finalPrompt);
        Assert.Contains("24-hour averages: availability 79.00%; packet loss 0.25%", finalPrompt);
        Assert.Contains("24-hour averages: availability 94.00%; response time 30.00 ms", finalPrompt);
        Assert.DoesNotContain("not reported", finalPrompt);
    }

    [Fact]
    public async Task InfrastructureBriefPublishesMapProgressAndAggregatedProviderUsage()
    {
        var latest = new DateTime(2026, 12, 28, 14, 0, 0, DateTimeKind.Utc);
        var store = new MemoryStore([new("swf", latest, 99.5)]);
        var stability = new InfrastructureStabilityCommands(store);
        var changes = new ChangeRequestCommands(new MemoryChangeStore([], null));
        var mops = new IntrusiveMopCommands(new MemoryMopStore([]));
        var context = new StubContext(new InfrastructureContext(0, [], [], [], [], [], []));
        var settings = new AiSmtpSettings(
            "http://llm", "openai_compatible", false, "model", true, 8192,
            null, null, null, null, null, null, false);
        var llm = new StubLlm(
            "## Bottom Line\nStable.",
            tokenUsage: new LlmTokenUsage(13, 5, 18, 2, 1));
        var progress = new List<BriefGenerationProgress>();

        var result = await new InfrastructureStabilityBriefCommands(
                stability,
                changes,
                mops,
                store,
                context,
                new StubAiSettings(settings),
                llm)
            .GenerateForDashboardAsync(
                latest,
                new InfrastructureContextScope(false, false, false, false, null),
                progress.Add,
                CancellationToken.None,
                bypassResponseCache: true);

        Assert.True(result.Success);
        Assert.Contains(progress, item => item.Stage == "map" && item.TotalItems > 0);
        Assert.Contains(progress, item => item.Stage == "synthesizing");
        var usage = Assert.IsType<BriefGenerationLlmUsage>(progress[^1].LlmUsage);
        Assert.True(usage.CacheBypassed);
        Assert.Equal("openai_compatible", usage.Provider);
        Assert.Equal("model", usage.Model);
        Assert.Equal(2, usage.CompletionCalls);
        Assert.Equal(26, usage.PromptTokens);
        Assert.Equal(10, usage.CompletionTokens);
        Assert.Equal(36, usage.TotalTokens);
        Assert.Equal(4, usage.ReasoningTokens);
        Assert.Equal(2, usage.CachedPromptTokens);
        Assert.Equal("stop", usage.LastFinishReason);
    }

    [Fact]
    public void HelixCalendarParsesTheRealExportAndIgnoresOtherColumns()
    {
        // Header and first row copied from a real Helix "Export Data" file (trailing comma, every value quoted).
        var changes = HelixChangeCalendarCsv.Parse(
            "\"Display ID\",\"Summary\",\"Start date\",\"End date\",\"Priority\",\"Status\",\"Risk Level\",\"Ticket Type\",\n" +
            "\"CRQ000000001204\",\"-HS13 Jump Host Server Replacement\",\"Dec 21, 2026, 12:00 PM\",\"Dec 21, 2026, 3:00 PM\",\"Low\",\"Scheduled\",\"Risk Level 3\",\"\"\n" +
            ",,,,,,,\n" +
            "\"crq000000123456\",\"Upgrade core router, phase 2\",\"\",\"\",\"High\",\"Draft\",\"risk level 5\",\"\"\n" +
            "\"CRQ000000123456\",\"Upgrade core router (day 2)\",\"\",\"\",\"High\",\"Draft\",\"Risk Level 5\",\"\"\n",
            SchedulerScheduleClock.CentralTimeZone);

        Assert.Equal([
            new ChangeRequest("CRQ000000001204", "-HS13 Jump Host Server Replacement", "Scheduled", 3,
                new DateTime(2026, 12, 21, 18, 0, 0, DateTimeKind.Utc), new DateTime(2026, 12, 21, 21, 0, 0, DateTimeKind.Utc)),
            new ChangeRequest("CRQ000000123456", "Upgrade core router, phase 2", "Draft", 5),
        ], changes);
        Assert.Equal(["Low", "Low", "Medium", "High", "High"], Enumerable.Range(1, 5).Select(HelixChangeCalendarCsv.RiskBand));
    }

    [Theory]
    [InlineData("Display ID,Summary,Status\nCRQ000000000001,A,Scheduled", "missing the Risk Level column")]
    [InlineData("Display ID,Summary,Status,Risk Level\nCRQ12345,A,Scheduled,Risk Level 1", "Row 2: Display ID \"CRQ12345\" is not CRQ followed by 12 digits.")]
    [InlineData("Display ID,Summary,Status,Risk Level\nCRQ000000000001,A,Scheduled,Risk Level 6", "Row 2: Risk Level \"Risk Level 6\"")]
    [InlineData("Display ID,Summary,Status,Risk Level\nCRQ000000000001,,Scheduled,Risk Level 2", "Row 2: Summary is required")]
    [InlineData("Display ID,Summary,Status,Risk Level,Start date\nCRQ000000000001,A,Scheduled,Risk Level 2,tomorrow", "Row 2: Start date \"tomorrow\" is not a date")]
    [InlineData("Display ID,Summary,Status,Risk Level,Start date,End date\nCRQ000000000001,A,Scheduled,Risk Level 2,\"Dec 21, 2026, 3:00 PM\",\"Dec 21, 2026, 12:00 PM\"", "Row 2: End date is before Start date.")]
    public void HelixCalendarRejectsBadRows(string csv, string message) =>
        Assert.Contains(message, Assert.Throws<ArgumentException>(() => HelixChangeCalendarCsv.Parse(csv, SchedulerScheduleClock.CentralTimeZone)).Message);

    [Fact]
    public async Task ChangeStoreReplacesTheCalendarOnEachImport()
    {
        var path = Path.Combine(Path.GetTempPath(), $"noc-ifc-changes-{Guid.NewGuid():N}.db");
        try
        {
            DatabaseMigrator.Migrate(path);
            var store = new SqliteChangeRequestStore(new SqliteConnectionFactory($"sqlite:///{path}"));
            var first = new DateTime(2026, 12, 28, 15, 0, 0, DateTimeKind.Utc);
            await store.ReplaceAsync([new("CRQ000000000001", "A", "Scheduled", 2), new("CRQ000000000002", "B", "Draft", 4)], first, CancellationToken.None);
            await store.ReplaceAsync([new("CRQ000000000002", "B", "Scheduled", 4, first.AddDays(2), first.AddDays(2).AddHours(3))], first.AddDays(1), CancellationToken.None);

            var (changes, importedAt) = await store.GetAsync(CancellationToken.None);
            Assert.Equal([new ChangeRequest("CRQ000000000002", "B", "Scheduled", 4, first.AddDays(2), first.AddDays(2).AddHours(3))], changes);
            Assert.Equal(first.AddDays(1), importedAt);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ContextStoreReturnsOnlyEventsOpenDuringTheWindowAndInScope()
    {
        var path = Path.Combine(Path.GetTempPath(), $"noc-ifc-context-{Guid.NewGuid():N}.db");
        try
        {
            DatabaseMigrator.Migrate(path);
            var connections = new SqliteConnectionFactory($"sqlite:///{path}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var seed = connection.CreateCommand();
                seed.CommandText = """
                    INSERT INTO monitored_locations (name, loc_type, priority, under_maintenance, maintenance_reason) VALUES
                        ('Hut 12', 'Fiber Hut', 'P1-Critical', 1, 'Splice work'), ('Sub 3', 'Substation', 'P2-High', 0, NULL);
                    INSERT INTO solarwinds_alerts (node_name, mapped_location, device_type, event_category, received_at, resolved_at) VALUES
                        ('r1', 'Hut 12', 'router', 'COMMS_EQUIPMENT', '2026-12-28 02:00:00.000000', '2026-12-28 04:00:00.000000'),
                        ('r1', 'Hut 12', 'switch', 'COMMS_EQUIPMENT', '2026-12-28 03:00:00.000000', NULL),
                        ('r9', 'Hut 12', 'router', 'COMMS_EQUIPMENT', '2026-12-20 03:00:00.000000', '2026-12-20 04:00:00.000000'),
                        ('p1', 'Sub 3', 'plc', 'SCADA', '2026-12-28 05:00:00.000000', NULL),
                        ('x1', NULL, 'server', 'COMPUTE', '2026-12-28 06:00:00.000000', NULL);
                    INSERT INTO fiber_incidents (status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id, on_site_contact_name, route_state, created_at_utc, updated_at_utc, closed_at_utc) VALUES
                        ('CLOSED', '2026-12-27 20:00:00.000000', 'Conway', 'Searcy', 's1', 's2', 'Pat', 'READY', '2026-12-27 20:00:00.000000', '2026-12-28 01:00:00.000000', '2026-12-28 01:00:00.000000'),
                        ('CLOSED', '2026-12-20 20:00:00.000000', 'Old', 'Old', 's1', 's2', 'Pat', 'READY', '2026-12-20 20:00:00.000000', '2026-12-21 01:00:00.000000', '2026-12-21 01:00:00.000000');
                    INSERT INTO regional_hazards (hazard_id, hazard_type, severity, title, status, effective_at, expires_at) VALUES
                        ('h1', 'Wind Advisory', 'Moderate', 'Wind Advisory for Pulaski', 'expired', '2026-12-28 00:00:00.000000', '2026-12-28 06:00:00.000000'),
                        ('h2', 'Wind Advisory', 'Moderate', 'Superseded copy', 'superseded', '2026-12-28 00:00:00.000000', '2026-12-28 06:00:00.000000'),
                        ('h3', 'Flood Watch', 'Severe', 'Old flood', 'expired', '2026-12-20 00:00:00.000000', '2026-12-21 00:00:00.000000');
                    INSERT INTO operational_emails (id, template_key, subject, body, fields_json, status, last_sent_at, group_id, bcc_copy_only, created_at, updated_at, to_recipients, cc_recipients, bcc_recipients, schedule_type, timezone) VALUES
                        (1, 'fiber_maintenance_notice', 'Fiber work A', 'b', '{"site":"Conway","start_time":"12/28/26 01:00 AM CST"}', 'sent', '2026-12-20 10:00:00.000000', 'g1', 0, '2026-12-20 10:00:00.000000', '2026-12-20 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (2, 'fiber_maintenance_notice', 'Fiber work B', 'b', '{}', 'sent', '2026-12-20 10:00:00.000000', 'g1', 0, '2026-12-20 10:00:00.000000', '2026-12-20 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (3, 'fiber_maintenance_notice', 'Fiber work copy', 'b', '{}', 'sent', '2026-12-20 10:00:00.000000', 'g1', 1, '2026-12-20 10:00:00.000000', '2026-12-20 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (4, 'morning_report', 'Morning', 'b', '{}', 'sent', '2026-12-28 12:00:00.000000', NULL, 0, '2026-12-28 12:00:00.000000', '2026-12-28 12:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (5, 'fiber_outage', 'Outage', 'b', 'not json', 'sent', '2026-12-28 03:00:00.000000', NULL, 0, '2026-12-28 03:00:00.000000', '2026-12-28 03:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (6, 'maintenance_notice', 'Never sent', 'b', '{}', 'scheduled', NULL, NULL, 0, '2026-12-28 03:00:00.000000', '2026-12-28 03:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (7, 'maintenance_notice', 'Too old', 'b', '{}', 'sent', '2026-12-01 03:00:00.000000', NULL, 0, '2026-12-01 03:00:00.000000', '2026-12-01 03:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago');
                    """;
                await seed.ExecuteNonQueryAsync();
            }
            var store = new SqliteInfrastructureContextStore(connections);
            var from = new DateTime(2026, 12, 27, 14, 0, 0, DateTimeKind.Utc);
            var to = from.AddHours(24);

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var logs = connection.CreateCommand();
                logs.CommandText = """
                    INSERT INTO shift_logs (id, analyst, author_role, shift_period, content, created_at, is_deleted) VALUES
                        (1, 'Pat', 'NOC', 'Morning', 'Searcy alarms', '2026-12-27 15:30:00.000000', 0),
                        (2, 'Lee', 'IT Network', 'Evening', 'Core quiet', '2026-12-28 01:00:00.000000', 0),
                        (3, 'Pat', 'NOC', 'End of Day', 'Generated rollup', '2026-12-28 05:00:00.000000', 0),
                        (4, 'Pat', 'NOC', 'Morning', 'Deleted', '2026-12-28 06:00:00.000000', 1),
                        (5, 'Pat', 'NOC', 'Morning', 'Too old', '2026-12-20 06:00:00.000000', 0);
                    """;
                await logs.ExecuteNonQueryAsync();
            }

            var all = await store.GetAsync(from, to, new InfrastructureContextScope(true, true, true, true, null, ShiftLogs: true), CancellationToken.None);
            Assert.Equal([1, 2], all.ShiftLogs.Select(log => log.Id));
            var nocOnly = await store.GetAsync(from, to, new InfrastructureContextScope(false, false, false, false, null, true, new HashSet<string> { "NOC" }), CancellationToken.None);
            Assert.Equal([1], nocOnly.ShiftLogs.Select(log => log.Id));
            Assert.Equal(4, all.AlertTotal);
            var hut = Assert.Single(all.AlertGroups, group => group.Site == "Hut 12");
            Assert.Equal(("Fiber Hut", "P1-Critical", "COMMS_EQUIPMENT", 2, 1), (hut.SiteType, hut.SitePriority, hut.Category, hut.Alerts, hut.Unresolved));
            Assert.Contains(all.AlertGroups, group => group.Site == "Unmapped node x1");
            Assert.Equal("Conway", Assert.Single(all.FiberIncidents).ALocation);
            Assert.Equal("Wind Advisory for Pulaski", Assert.Single(all.Weather).Title);
            Assert.Equal("Splice work", Assert.Single(all.Maintenance).Reason);
            Assert.Equal([5, 1], all.OperationalEmails.Select(email => email.Id));
            Assert.Equal("Conway", all.OperationalEmails[1].Fields["site"]);
            Assert.Empty(all.OperationalEmails[0].Fields);

            var fiberHutsOnly = await store.GetAsync(from, to, new InfrastructureContextScope(true, false, false, false, new HashSet<string> { "Fiber Hut" }), CancellationToken.None);
            Assert.Equal(2, fiberHutsOnly.AlertTotal);
            Assert.Equal(["Hut 12"], fiberHutsOnly.AlertGroups.Select(group => group.Site));
            Assert.Empty(fiberHutsOnly.FiberIncidents);
            Assert.Empty(fiberHutsOnly.Weather);
            Assert.Empty(fiberHutsOnly.OperationalEmails);
            Assert.Empty(fiberHutsOnly.ShiftLogs);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("", "Detail", "High", "2026-12-28", "Desc", "Work orders is required.")]
    [InlineData("WO-1", "Detail", "Severe", "2026-12-28", "Desc", "Level must be Low, Medium, or High.")]
    [InlineData("WO-1", "Detail", "High", "12/28/2026", "Desc", "Date must be a calendar date (YYYY-MM-DD).")]
    [InlineData("WO-1", " ", "High", "2026-12-28", "Desc", "Summary is required.")]
    [InlineData("WO-1", "Detail", "High", "2026-12-28", null, "Description is required.")]
    public async Task MopCommandsRejectInvalidFields(string workOrders, string details, string level, string date, string? description, string message)
    {
        var commands = new IntrusiveMopCommands(new MemoryMopStore([]));
        var error = await Assert.ThrowsAsync<ArgumentException>(() => commands.AddAsync(workOrders, details, level, date, description, "admin", DateTime.UtcNow, CancellationToken.None));
        Assert.Equal(message, error.Message);
    }

    [Fact]
    public async Task MopStoreAddsListsByDateAndDeletes()
    {
        var path = Path.Combine(Path.GetTempPath(), $"noc-ifc-mops-{Guid.NewGuid():N}.db");
        try
        {
            DatabaseMigrator.Migrate(path);
            var commands = new IntrusiveMopCommands(new SqliteIntrusiveMopStore(new SqliteConnectionFactory($"sqlite:///{path}")));
            var now = new DateTime(2026, 12, 28, 15, 0, 0, DateTimeKind.Utc);
            var first = await commands.AddAsync(" WO-1 ", "Splice", "high", "2026-12-20", "Old", "admin", now, CancellationToken.None);
            var second = await commands.AddAsync("WO-2", "Reload", "Medium", "2026-12-29", "New", "admin", now, CancellationToken.None);

            Assert.Equal(new IntrusiveMop(first.Id, "WO-1", "Splice", "High", new DateOnly(2026, 12, 20), "Old", "admin", now), first);
            Assert.Equal([second.Id, first.Id], (await commands.ListAsync(null, CancellationToken.None)).Select(mop => mop.Id));
            Assert.Equal([second], await commands.ListAsync(new DateOnly(2026, 12, 21), CancellationToken.None));
            Assert.True(await commands.DeleteAsync(first.Id, CancellationToken.None));
            Assert.False(await commands.DeleteAsync(first.Id, CancellationToken.None));

            // Suggestion sources: Fiber Maintenance Notifications that are sent or scheduled, one per fan-out group, not BCC copies, not yet added.
            await using (var connection = new SqliteConnectionFactory($"sqlite:///{path}").Create())
            {
                await connection.OpenAsync();
                await using var seed = connection.CreateCommand();
                seed.CommandText = """
                    INSERT INTO operational_emails (id, template_key, subject, body, fields_json, status, last_sent_at, scheduled_at, group_id, bcc_copy_only, created_at, updated_at, to_recipients, cc_recipients, bcc_recipients, schedule_type, timezone) VALUES
                        (11, 'fiber_maintenance_notice', 'Group A', 'b', '{"ticket_title":"Splice"}', 'sent', '2026-12-27 10:00:00.000000', NULL, 'g1', 0, '2026-12-27 10:00:00.000000', '2026-12-27 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (12, 'fiber_maintenance_notice', 'Group B', 'b', '{}', 'sent', '2026-12-27 10:00:00.000000', NULL, 'g1', 0, '2026-12-27 10:00:00.000000', '2026-12-27 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (13, 'fiber_maintenance_notice', 'Copy', 'b', '{}', 'sent', '2026-12-27 10:00:00.000000', NULL, NULL, 1, '2026-12-27 10:00:00.000000', '2026-12-27 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (14, 'fiber_maintenance_notice', 'Scheduled', 'b', 'bad json', 'scheduled', NULL, '2027-01-04 15:00:00.000000', NULL, 0, '2026-12-28 10:00:00.000000', '2026-12-28 10:00:00.000000', '[]', '[]', '[]', 'once', 'America/Chicago'),
                        (15, 'fiber_maintenance_notice', 'Failed', 'b', '{}', 'failed', NULL, NULL, NULL, 0, '2026-12-28 10:00:00.000000', '2026-12-28 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (16, 'maintenance_notice', 'Not fiber', 'b', '{}', 'sent', '2026-12-28 10:00:00.000000', NULL, NULL, 0, '2026-12-28 10:00:00.000000', '2026-12-28 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (17, 'fiber_maintenance_notice', 'Already added', 'b', '{}', 'sent', '2026-12-28 10:00:00.000000', NULL, NULL, 0, '2026-12-28 10:00:00.000000', '2026-12-28 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago'),
                        (18, 'fiber_maintenance_notice', 'Too old', 'b', '{}', 'sent', '2026-09-01 10:00:00.000000', NULL, NULL, 0, '2026-09-01 10:00:00.000000', '2026-09-01 10:00:00.000000', '[]', '[]', '[]', 'immediate', 'America/Chicago');
                    """;
                await seed.ExecuteNonQueryAsync();
            }
            await commands.AddAsync("WO-17", "From 17", "Low", "2026-12-30", "x", "admin", now, CancellationToken.None, sourceEmailId: 17);
            await Assert.ThrowsAsync<InvalidOperationException>(() => commands.AddAsync("WO-17", "Again", "Low", "2026-12-30", "x", "admin", now, CancellationToken.None, sourceEmailId: 17));
            var store = new SqliteIntrusiveMopStore(new SqliteConnectionFactory($"sqlite:///{path}"));
            var sources = await store.GetFiberMaintenanceSourcesAsync(now.AddDays(-60), 20, CancellationToken.None);
            Assert.Equal([14, 11], sources.Select(source => source.EmailId));
            Assert.Empty(sources[0].Fields);
            Assert.Equal("Splice", sources[1].Fields["ticket_title"]);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(path);
        }
    }

    [Fact]
    public async Task FiberMaintenanceNoticesBecomeMopSuggestions()
    {
        var now = new DateTime(2026, 12, 28, 18, 0, 0, DateTimeKind.Utc);
        var commands = new IntrusiveMopCommands(new MemoryMopStore([], [
            new(21, "sent", "Fiber Maintenance: Conway", new Dictionary<string, string>
            {
                ["ticket_title"] = "Conway Hut splice enclosure replacement", ["reference"] = "CRQ000000001311", ["impact"] = "Medium",
                ["start_time"] = "12/29/26 10:00 PM CST", ["end_time"] = "12/30/26 04:00 AM CST", ["work_scope"] = "Replace damaged splice enclosure",
                ["disruption"] = "Potentially Disruptive", ["mop_type"] = "Standard", ["expected_impact"] = "Brief hits on the SWF west ring",
                ["contact"] = "555-0100",
            }, now.AddDays(-5), null),
            new(22, "scheduled", "Fiber Maintenance: Searcy", new Dictionary<string, string> { ["impact"] = "None", ["work_scope"] = "Re-terminate pigtails" }, null, new DateTime(2027, 1, 4, 15, 0, 0, DateTimeKind.Utc)),
            new(23, "sent", "Fiber Maintenance: Old", new Dictionary<string, string> { ["start_time"] = "12/01/26 09:00 AM" }, now.AddDays(-30), null),
            new(24, "sent", "Subject only", new Dictionary<string, string> { ["impact"] = "Unknown" }, now, null),
        ]));

        var suggestions = await commands.SuggestFromFiberMaintenanceAsync(now, CancellationToken.None);

        Assert.Equal([21, 22, 24], suggestions.Select(suggestion => suggestion.EmailId));
        var conway = suggestions[0];
        Assert.Equal(("CRQ000000001311", "Conway Hut splice enclosure replacement", "Medium", new DateOnly(2026, 12, 29)), (conway.WorkOrders, conway.Summary, conway.Level, conway.Date));
        Assert.Equal("Replace damaged splice enclosure\nWindow: 12/29/26 10:00 PM CST to 12/30/26 04:00 AM CST\nDisruption: Potentially Disruptive\nMOP type: Standard\nExpected impact: Brief hits on the SWF west ring", conway.Description);
        Assert.Equal(("", "Re-terminate pigtails", "Low", new DateOnly(2027, 1, 4)), (suggestions[1].WorkOrders, suggestions[1].Summary, suggestions[1].Level, suggestions[1].Date));
        Assert.Equal(("Subject only", (string?)null, (DateOnly?)null), (suggestions[2].Summary, suggestions[2].Level, suggestions[2].Date));
    }

    private sealed class MemoryMopStore(IReadOnlyList<IntrusiveMop> mops, IReadOnlyList<MopSuggestionSource>? suggestionSources = null) : IIntrusiveMopStore
    {
        public Task<IntrusiveMop> AddAsync(IntrusiveMop mop, CancellationToken cancellationToken) => Task.FromResult(mop);
        public Task<bool> DeleteAsync(int id, CancellationToken cancellationToken) => Task.FromResult(false);
        public Task<IReadOnlyList<IntrusiveMop>> ListAsync(DateOnly? fromDate, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<IntrusiveMop>>(mops.Where(mop => fromDate is null || mop.Date >= fromDate).ToArray());
        public Task<IReadOnlyList<MopSuggestionSource>> GetFiberMaintenanceSourcesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<MopSuggestionSource>>(suggestionSources ?? []);
    }

    private sealed class StubContext(InfrastructureContext context) : IInfrastructureContextStore
    {
        public DateTime From { get; private set; }
        public DateTime To { get; private set; }

        public Task<InfrastructureContext> GetAsync(DateTime fromUtc, DateTime toUtc, InfrastructureContextScope scope, CancellationToken cancellationToken)
        {
            (From, To) = (fromUtc, toUtc);
            return Task.FromResult(context);
        }
    }

    private sealed class MemoryChangeStore(IReadOnlyList<ChangeRequest> changes, DateTime? importedAt) : IChangeRequestStore
    {
        public Task ReplaceAsync(IReadOnlyList<ChangeRequest> imported, DateTime importedAtUtc, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<(IReadOnlyList<ChangeRequest> Changes, DateTime? ImportedAtUtc)> GetAsync(CancellationToken cancellationToken) => Task.FromResult((changes, importedAt));
    }

    private sealed class StubAiSettings(AiSmtpSettings settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(settings);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm(
        string? response,
        LlmModelTokenLimits? limits = null,
        LlmTokenUsage? tokenUsage = null) : ILlmChatCompletionClient
    {
        public string? Facts { get; private set; }
        public string? System { get; private set; }
        public LlmProviderSettings? Settings { get; private set; }
        public int MaxTokens { get; private set; }
        public List<(string System, string User)> Requests { get; } = [];

        public Task<LlmModelTokenLimits> GetModelTokenLimitsAsync(LlmProviderSettings settings, CancellationToken cancellationToken) =>
            Task.FromResult(limits ?? LlmModelTokenLimits.Baseline);

        public Task<LlmChatCompletionResult> CompleteAsync(LlmProviderSettings settings, IReadOnlyList<LlmChatMessage> messages, double temperature, int maxTokens, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Settings = settings;
            MaxTokens = maxTokens;
            Facts = messages[^1].Content;
            System = messages[0].Content;
            Requests.Add((System, Facts));
            var usage = tokenUsage ?? new LlmTokenUsage(100, 50, 150, 20, 10);
            return Task.FromResult(response is null
                ? new LlmChatCompletionResult(false, null, "offline", Usage: usage)
                : new LlmChatCompletionResult(true, response, null, "stop", usage));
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
        public IReadOnlyList<InfrastructureStabilityDeviceSummary> Devices { get; set; } = [];

        public Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> imported, DateTime deleteBeforeUtc, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<IReadOnlyList<InfrastructureStabilitySample>> GetHourlyAveragesSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<InfrastructureStabilitySample>>(samples.Where(sample => sample.SampledAtUtc >= sinceUtc).ToArray());

        public Task<IReadOnlyList<InfrastructureStabilityDeviceSummary>> GetDevicesAsync(string metric, DateTime fromUtc, DateTime toUtc, CancellationToken cancellationToken) =>
            Task.FromResult(Devices);
    }
}
