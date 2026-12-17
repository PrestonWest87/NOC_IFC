using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Settings;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Settings;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class GlobalBriefGenerationCommandsTests
{
    [Fact]
    public async Task MapsEvidenceAndSavesNarrativeGlobalBriefWithoutCisDiagnostics()
    {
        var usArticle = Article(1, "APT29 targets Texas power grid", "Attack activity observed.", "Cyber: Malware & Threats");
        var internationalArticle = Article(2, "Ransomware attacks European hospitals", "Healthcare disruption reported.", "Cyber: Malware & Threats");
        var executive = new StubExecutiveIntelStore(Inputs(usArticle), [usArticle, internationalArticle]);
        var dashboard = new StubDashboardStore { Hazards = [Hazard("Tornado Warning", "Pulaski County")] };
        var settings = new StubSettingsStore(ActiveSettings());
        var kev = new StubKevStore();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "- APT29 targets Texas power grid using malware CVE-2026-1234\n- Ransomware attacks European hospitals", null),
            new LlmChatCompletionResult(true, "TYPE: Tornado Warning; LOCATION: Pulaski County", null),
            new LlmChatCompletionResult(true, """
                ## Executive Global Threat Assessment (BLUF)
                A targeted actor and vulnerability affect U.S. power infrastructure, while ransomware threatens international healthcare. The evidence supports continued monitoring and validation against internal telemetry.

                ## U.S. Critical Infrastructure Threat Landscape
                Reporting identifies APT29 activity against the Texas Electric/Power Grid, including a reference to CVE-2026-1234. The article does not establish a compromise of local systems.

                ## Global Threat Campaigns & Material Disruptions
                Separate reporting describes ransomware activity affecting European hospitals.

                ## Vulnerability & Exploit Trends
                CVE-2026-1234 is the specific vulnerability cited in the mapped power-grid reporting. Validate applicability before assigning internal exposure.

                ## Regional Weather & Perimeter Summary
                A Tornado Warning affected Pulaski County during the reporting window.

                ## Recommended Actions (Prioritized)
                1. IMMEDIATE: Validate the cited vulnerability against applicable infrastructure.
                2. SHORT-TERM: Monitor the Texas power-grid and healthcare reporting for confirmed updates.
                3. MONITORING: Review the Pulaski County warning against local continuity procedures.

                **Scope note:** This summarizes external OSINT and regional conditions, not the Internal Asset Risk Brief or internal asset exposure.
                """, null));
        var command = CreateCommand(
            executive,
            dashboard,
            settings,
            llm,
            kev);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(result.Brief, dashboard.SavedGlobalBrief);
        Assert.StartsWith("## Executive Global Threat Assessment (BLUF)", result.Brief);
        Assert.Contains("U.S. Critical Infrastructure Threat Landscape", result.Brief);
        Assert.Contains("Electric/Power Grid", result.Brief);
        Assert.Contains("APT29", result.Brief);
        Assert.Contains("CVE-2026-1234", result.Brief);
        Assert.Contains("Global Threat Campaigns & Material Disruptions", result.Brief);
        Assert.Contains("Tornado Warning", result.Brief);
        Assert.Contains("U.S. power infrastructure", result.Brief);
        Assert.Contains("Recommended Actions (Prioritized)", result.Brief);
        Assert.Contains("not the separate Internal Asset Risk Brief", llm.Calls[^1].Messages[0].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("Global CIS Assessment", result.Brief);
        Assert.DoesNotContain("Applied scoring settings", result.Brief);
        Assert.DoesNotContain("Source status and evidence", result.Brief);
        Assert.DoesNotContain("C=5 L=1", result.Brief);
        Assert.DoesNotContain("THREAT LEVEL:", result.Brief, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(3, llm.Calls.Count);
        Assert.NotNull(kev.AddedAfterUtc);
        Assert.Equal(DateTime.MinValue, kev.AddedAfterUtc.Value);
        Assert.Equal("complete", progress[^1].Stage);
        Assert.Equal(100, progress[^1].Percent);
    }

    [Fact]
    public async Task IncludesWatchBandFullContentAndReducesMappedThreatsIntoTheReport()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"APT29 targets Texas power grid event {index}",
                "Distinct threat activity reported.", "Cyber: Malware & Threats", 45))
            .ToArray();
        articles[0] = articles[0] with { FullContent = new string('x', 250) + " Full article body sentinel." };
        var firstMappedBatch = string.Join('\n', Enumerable.Range(1, 24)
            .Select(index => $"- APT29 targets Texas power grid event {index} using distinct technique {index}."));
        var dashboard = new StubDashboardStore();
        var executive = new StubExecutiveIntelStore(Inputs(articles[0]), articles);
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, firstMappedBatch, null),
            new LlmChatCompletionResult(true, "- APT29 targets Texas power grid event 25 using a distinct technique.", null),
            new LlmChatCompletionResult(true,
                "Mapped reporting describes repeated APT29 activity against the Texas power grid across distinct events.", null),
            new LlmChatCompletionResult(true, """
                ## Executive Global Threat Assessment (BLUF)
                Multiple reports describe APT29 activity targeting the Texas power grid. The material is open-source reporting and does not establish local compromise.

                ## U.S. Critical Infrastructure Threat Landscape
                The reporting describes a repeated grid-focused campaign and calls for validation against internal telemetry.

                ## Global Threat Campaigns & Material Disruptions
                No additional global campaign was established by this evidence.

                ## Vulnerability & Exploit Trends
                The mapped records should be validated against deployed products before patch prioritization.

                ## Regional Weather & Perimeter Summary
                No significant local hazards or perimeter incidents were reported.

                ## Recommended Actions (Prioritized)
                1. IMMEDIATE: Validate affected products against the internal inventory.
                2. SHORT-TERM: Monitor for corroborating reporting and technical indicators.
                3. MONITORING: Confirm no related activity in internal telemetry.

                **Scope note:** This is the Global Threat Brief, not the Internal Asset Risk Brief.
                """, null));
        var command = CreateCommand(executive, dashboard, new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("Full article body sentinel", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("watch", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("event 25", llm.Calls[2].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("repeated APT29 activity", llm.Calls[3].Messages[1].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("event 25", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Global CIS Assessment", result.Brief, StringComparison.Ordinal);
        Assert.Equal(4, llm.Calls.Count);
    }

    [Fact]
    public async Task UsesConfiguredContextWindowForMapAndReductionBudgets()
    {
        var articles = Enumerable.Range(1, 5)
            .Select(index => Article(index, $"APT29 targets Texas power grid event {index}",
                "Distinct threat activity reported.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "first map findings", null),
            new LlmChatCompletionResult(true, "second map findings", null),
            new LlmChatCompletionResult(true, "third map findings", null),
            new LlmChatCompletionResult(true, "digest of first and second map findings", null),
            new LlmChatCompletionResult(true, "digest of third map findings", null),
            new LlmChatCompletionResult(true, "combined cyber digest", null),
            new LlmChatCompletionResult(true, """
                ## Executive Global Threat Assessment (BLUF)
                Multiple reports describe APT29 activity targeting the Texas power grid. This public reporting should be validated against internal telemetry before drawing conclusions about local exposure.

                ## U.S. Critical Infrastructure Threat Landscape
                The reports concern electric-grid infrastructure and describe repeated activity across several source records.

                ## Global Threat Campaigns & Material Disruptions
                No additional global campaign was established in the available evidence.

                ## Vulnerability & Exploit Trends
                Validate products and vulnerabilities cited in the source reports against the internal inventory.

                ## Regional Weather & Perimeter Summary
                No significant local hazards or perimeter incidents were reported.

                ## Recommended Actions (Prioritized)
                1. IMMEDIATE: Validate the reported products against internal assets.
                2. SHORT-TERM: Monitor for corroborating reporting and technical indicators.
                3. MONITORING: Review internal telemetry for related activity.

                **Scope note:** This is the Global Threat Brief, not the Internal Asset Risk Brief.
                """, null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 8192)),
            llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.All(llm.Calls.Take(3), call => Assert.Equal(4096, call.MaxTokens));
        Assert.All(llm.Calls.Skip(3).Take(3), call => Assert.Equal(1024, call.MaxTokens));
        Assert.Equal(2048, llm.Calls[^1].MaxTokens);
        Assert.Contains("combined cyber digest", llm.Calls[^1].Messages[1].Content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RetriesAnEmptyFinalReportResponseWithMoreOutputCapacity()
    {
        var article = Article(1, "APT29 targets Texas power grid", "Distinct threat activity reported.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        var progress = new List<BriefGenerationProgress>();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 targets the Texas power grid.", null),
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response."),
            new LlmChatCompletionResult(true, """
                ## Executive Global Threat Assessment (BLUF)
                Reporting describes APT29 activity targeting the Texas power grid. This public reporting does not establish local compromise.

                ## U.S. Critical Infrastructure Threat Landscape
                The reporting concerns electric-grid infrastructure and should be validated against internal telemetry.

                ## Global Threat Campaigns & Material Disruptions
                No additional global campaign was established by the available evidence.

                ## Vulnerability & Exploit Trends
                Validate products and vulnerabilities cited in the source reporting against the internal inventory.

                ## Regional Weather & Perimeter Summary
                No significant local hazards or perimeter incidents were reported.

                ## Recommended Actions (Prioritized)
                1. IMMEDIATE: Validate the reported products against internal assets.
                2. SHORT-TERM: Monitor for corroborating reporting.
                3. MONITORING: Check internal telemetry for related activity.

                **Scope note:** This is the Global Threat Brief, not the Internal Asset Risk Brief.
                """, null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard,
            new StubSettingsStore(ActiveSettings()), llm);

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(4096, llm.Calls[1].MaxTokens);
        Assert.Equal(8192, llm.Calls[2].MaxTokens);
        Assert.Equal(llm.Calls[1].Messages[1].Content, llm.Calls[2].Messages[1].Content);
        Assert.Contains(progress, item => item.Stage == "synthesizing"
            && item.Message.Contains("retrying report synthesis", StringComparison.OrdinalIgnoreCase));
        Assert.StartsWith("## Executive Global Threat Assessment (BLUF)", result.Brief);
        Assert.Equal(3, llm.Calls.Count);
    }

    [Fact]
    public async Task NoDataBriefOmitsCisScoringDiagnostics()
    {
        var dashboard = new StubDashboardStore();
        var llm = new StubLlm();
        var command = CreateCommand(
            new StubExecutiveIntelStore(EmptyInputs(), []),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("No significant cyber threat intelligence", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Global CIS Assessment", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Applied scoring settings", result.Brief, StringComparison.Ordinal);
        Assert.Empty(llm.Calls);
    }

    [Fact]
    public async Task DoesNotPersistBriefWhenMapCallsFail()
    {
        var article = Article(1, "APT29 targets a power grid", "Threat activity.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(new LlmChatCompletionResult(false, null, "offline"));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard, new StubSettingsStore(ActiveSettings()), llm);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal("Intelligence processing failed.", result.Message);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal("error", progress[^1].Stage);
    }

    [Fact]
    public async Task RejectsALaterFailedMapChunkInsteadOfSavingPartialSynthesis()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "first map chunk", null),
            new LlmChatCompletionResult(false, null, "offline"));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal("Intelligence processing failed.", result.Message);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task ReportsReducerProviderFailureAndPreservesLastSuccessfulBrief()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "first mapped batch", null),
            new LlmChatCompletionResult(true, "second mapped batch", null),
            new LlmChatCompletionResult(false, null, "The openai_compatible endpoint returned HTTP 413."));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Cyber intelligence synthesis failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("HTTP 413", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal(3, llm.Calls.Count);
    }

    [Fact]
    public async Task RetriesAnEmptyReducerResponseBeforeFailingGeneration()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "first mapped batch", null),
            new LlmChatCompletionResult(true, "second mapped batch", null),
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response."),
            new LlmChatCompletionResult(true,
                "The evidence describes repeated APT29 activity targeting power-grid infrastructure.", null),
            new LlmChatCompletionResult(true, """
                ## Executive Global Threat Assessment (BLUF)
                Reporting describes a repeated APT29 campaign targeting power-grid infrastructure. The available evidence is open-source reporting and does not establish local compromise.

                ## U.S. Critical Infrastructure Threat Landscape
                The reports describe activity against electric infrastructure and should be validated against internal telemetry.

                ## Global Threat Campaigns & Material Disruptions
                No additional global campaign was established by the mapped reporting.

                ## Vulnerability & Exploit Trends
                Validate products and vulnerabilities cited in the source reporting before prioritization.

                ## Regional Weather & Perimeter Summary
                No significant local hazards or perimeter incidents were reported.

                ## Recommended Actions (Prioritized)
                1. IMMEDIATE: Validate affected products against the asset inventory.
                2. SHORT-TERM: Monitor for corroborating reports.
                3. MONITORING: Check internal telemetry for related activity.

                **Scope note:** This is the Global Threat Brief, not the Internal Asset Risk Brief.
                """, null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(llm.Calls[2].Messages[1].Content, llm.Calls[3].Messages[1].Content);
        Assert.True(llm.Calls[3].MaxTokens > llm.Calls[2].MaxTokens);
        Assert.Contains("repeated APT29 campaign", result.Brief, StringComparison.Ordinal);
        Assert.Equal(5, llm.Calls.Count);
    }

    [Fact]
    public async Task RejectsAReportThatClaimsAConflictingCisLevel()
    {
        var article = Article(1, "APT29 targets Texas power grid", "Attack activity observed.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 targets the power grid", null),
            new LlmChatCompletionResult(true, "Global CIS risk level is RED. APT29 targets the power grid.", null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard, new StubSettingsStore(ActiveSettings()), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("conflicted with the calculated CIS assessment", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
    }

    private static GlobalBriefGenerationCommands CreateCommand(
        StubExecutiveIntelStore executive,
        StubDashboardStore dashboard,
        StubSettingsStore settings,
        StubLlm llm,
        StubKevStore? kev = null) => new(
        new ExecutiveIntelQueries(executive),
        kev ?? new StubKevStore(),
        new DashboardQueries(dashboard),
        new ThreatStatusQueries(new StubThreatStatusStore()),
        dashboard,
        settings,
        llm);

    private static ExecutiveIntelInputs Inputs(ThreatArticle article) => new(
        new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
        [],
        [article],
        [article],
        [], [], [], 0,
        [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates());

    private static ExecutiveIntelInputs EmptyInputs() => new(
        new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
        [], [], [], [], [], [], 0,
        [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates());

    private static ThreatArticle Article(int id, string title, string summary, string category, double score = 85) => new(
        id, title, $"https://example.test/{id}", summary, DateTime.UtcNow, "Threat Intel", score, category,
        [], false, null, null, null, false, DateTime.UtcNow, null, null, null, null,
        new ArticleScoreAssessment(score, 0, null, ArticleScoreBands.FromScore(score), ArticleScoreStatuses.Scored,
            ArticleScoreConfidenceLevels.High, "medium", 2, DateTime.UtcNow, [], ["example.test"]));

    private static IReadOnlyList<ThreatSourceSyncState> FreshSourceStates()
    {
        var now = DateTime.UtcNow;
        return
        [
            new(ThreatSourceKeys.RssFeed(1), ThreatSourceKinds.RssFeed, now, now, null, 200, 5, 1, 1),
            new(ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, now, now, null, 200, 5, 0, 0),
            new(ThreatSourceKeys.Crime, ThreatSourceKinds.Crime, now, now, null, 200, 5, 0, 0),
        ];
    }

    private static DashboardRegionalHazard Hazard(string title, string location) => new(
        1, "hazard-1", "Tornado Warning", "Severe", title, "Storm details", location,
        DateTime.UtcNow, DateTime.UtcNow, "active", null, null, null, DateTime.UtcNow.AddHours(1),
        null, "Alert", null, "state", "county");

    private static AiSmtpSettings ActiveSettings(int contextWindow = 128_000) => new(
        "https://llm.example.test", "openai_compatible", true, "test-model", true, contextWindow,
        false, null, null, null, null, null, false);

    private sealed class StubExecutiveIntelStore(ExecutiveIntelInputs inputs, IReadOnlyList<ThreatArticle>? scored = null) : IExecutiveIntelStore
    {
        public Task<ExecutiveIntelInputs> GetInputsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(inputs);
        public Task<IReadOnlyList<ThreatArticle>> GetRecentScoredArticlesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>(scored ?? []);
        public Task<IReadOnlyList<ThreatArticle>> GetRecentIntelArticlesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>(scored ?? []);
        public Task SaveDailyThreatScoreAsync(
            DateTime recordDateUtc, int cyberPoints, int physicalPoints, double cyberBaseline, double physicalBaseline,
            CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubDashboardStore : IOperationalDashboardStore
    {
        public IReadOnlyList<DashboardRegionalHazard> Hazards { get; init; } = [];
        public string? SavedGlobalBrief { get; private set; }
        public void SeedGlobalBrief(string content) => SavedGlobalBrief = content;
        public Task<DashboardMetrics> GetMetricsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new DashboardMetrics(0, 0, 0, 0));
        public Task RecordMetricSampleAsync(DateTime hourUtc, DashboardMetrics metrics, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardMetricSample>>([]);

        public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(DateTime nowUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult(Hazards);
        public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DailyThreatScoreEntry>>([]);
        public Task<DashboardBriefSnapshot?> GetBriefsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DashboardBriefSnapshot?>(null);
        public Task<bool> SaveUnifiedBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
        public Task<bool> SaveGlobalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken)
        {
            SavedGlobalBrief = content;
            return Task.FromResult(true);
        }
        public Task<bool> SaveInternalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }

    private sealed class StubKevStore(IReadOnlyList<CisaKevEntry>? entries = null) : ICisaKevStore
    {
        private readonly IReadOnlyList<CisaKevEntry> _entries = entries ??
            [new CisaKevEntry(1, "CVE-2026-1234", "Vendor", "Router", "Command injection", DateTime.UtcNow, null, null, null)];
        public DateTime? AddedAfterUtc { get; private set; }
        public Task<int> InsertMissingAsync(IReadOnlyList<CisaKevEntry> entries, CancellationToken cancellationToken) =>
            Task.FromResult(0);
        public Task<IReadOnlyList<CisaKevEntry>> GetRecentAsync(int limit, DateTime addedAfterUtc, CancellationToken cancellationToken)
        {
            AddedAfterUtc = addedAfterUtc;
            return Task.FromResult<IReadOnlyList<CisaKevEntry>>(_entries.Take(limit).ToArray());
        }
    }

    private sealed class StubThreatStatusStore : IThreatStatusStore
    {
        public Task<IReadOnlyList<CloudOutageEntry>> GetCloudOutagesAsync(bool activeOnly, DateTime updatedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<CloudOutageEntry>>([]);
        public Task<IReadOnlyList<CrimeIncidentEntry>> GetRecentCrimesAsync(double maxDistance, DateTime occurredAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<CrimeIncidentEntry>>([]);
        public Task<Microsoft365StatusSnapshot> GetMicrosoft365StatusAsync(DateTime updatedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new Microsoft365StatusSnapshot(null, null, null, []));
    }

    private sealed class StubSettingsStore(AiSmtpSettings? settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult(settings);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("saved-key");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm(params LlmChatCompletionResult[] responses) : ILlmChatCompletionClient
    {
        public List<(IReadOnlyList<LlmChatMessage> Messages, double Temperature, int MaxTokens)> Calls { get; } = [];
        public Task<LlmChatCompletionResult> CompleteAsync(
            LlmProviderSettings settings,
            IReadOnlyList<LlmChatMessage> messages,
            double temperature,
            int maxTokens,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            Calls.Add((messages, temperature, maxTokens));
            return Task.FromResult(responses[Calls.Count - 1]);
        }
    }
}
