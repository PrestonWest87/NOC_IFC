using System.Text.Json;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class InternalBriefGenerationCommandsTests
{
    [Fact]
    public async Task CorrelatesAssetsAndPersistsACompleteInternalBrief()
    {
        var snapshot = Snapshot(
            "[{\"Identifier\":\"Firewall\",\"IP Address\":\"192.0.2.1\",\"OS\":\"PAN-OS 11\",\"OSINT Risk Score\":95,\"OSINT Threat Matches\":1,\"Top Threat Reference\":\"CVE-2026-1234\"}]",
            "[{\"Software Name\":\"Windows Server 2022\",\"risk_level\":\"HIGH\",\"OSINT Risk Score\":90,\"Active OSINT Matches\":1,\"Top Threat Reference\":\"CVE-2026-1234\"}]");
        var store = new StubDashboardStore();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "Correlated Firewall exposure for CVE-2026-1234.", null),
            new LlmChatCompletionResult(true, "## Executive Internal Risk Assessment\nPatch the firewall.", null));
        var settings = ActiveSettings() with
        {
            LlmProvider = "vllm",
            LlmEnableThinking = true,
            LlmInternalBriefEnableThinking = false,
        };
        var command = new InternalBriefGenerationCommands(
            new InternalRiskQueries(new StubInternalRiskStore(snapshot)), new StubKevStore(), store,
            new StubSettingsStore(settings), llm);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(result.Brief, store.SavedInternalBrief);
        Assert.Contains("CVE-2026-1234", llm.Calls[0].Messages[1].Content);
        Assert.Contains("Firewall (192.0.2.1) | OS: PAN-OS 11", llm.Calls[0].Messages[1].Content);
        Assert.Contains("Windows Server 2022", llm.Calls[0].Messages[1].Content);
        Assert.Contains("Total Assets Monitored: 2", llm.Calls[1].Messages[0].Content);
        Assert.Contains("Internal risk posture: Elevated", llm.Calls[1].Messages[0].Content);
        Assert.DoesNotContain("Internal CIS Risk Level", llm.Calls[1].Messages[0].Content);
        PlainLanguagePromptAssertions.AssertApplied(llm.Calls[1].Messages[0].Content);
        PlainLanguagePromptAssertions.AssertNotApplied(llm.Calls[0].Messages[0].Content);
        Assert.DoesNotContain("Internal CIS Assessment", result.Brief);
        Assert.DoesNotContain("Applied scoring settings", result.Brief);
        Assert.DoesNotContain("Source status and evidence", result.Brief);
        Assert.DoesNotContain("Score: 2 | Level: YELLOW", result.Brief);
        Assert.DoesNotContain("C=5 L=3", result.Brief);
        Assert.DoesNotContain("S=3; N=3", result.Brief);
        Assert.Equal(2, llm.Calls.Count);
        Assert.All(llm.RequestSettings, request => Assert.False(request.EnableThinking));
        Assert.All(llm.TokenBudgets, budget => Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, budget));
        Assert.Equal("complete", progress[^1].Stage);
        Assert.Equal(100, progress[^1].Percent);
    }

    [Fact]
    public async Task RejectsMissingSnapshotDisabledAiAndFailedCorrelationWithoutSaving()
    {
        var store = new StubDashboardStore();
        var disabledLlm = new StubLlm();
        var missing = await new InternalBriefGenerationCommands(
                new InternalRiskQueries(new StubInternalRiskStore(null)), new StubKevStore(), store,
                new StubSettingsStore(ActiveSettings()), disabledLlm)
            .GenerateAsync(_ => { }, CancellationToken.None);
        Assert.Equal("No internal risk snapshot available. Trigger an internal risk calculation first.", missing.Message);

        var snapshot = Snapshot("[{\"Identifier\":\"host-1\"}]", "[]");
        var legacy = snapshot with { Assessment = null, ScoringDetailsJson = null };
        var legacyResult = await new InternalBriefGenerationCommands(
                new InternalRiskQueries(new StubInternalRiskStore(legacy)), new StubKevStore(), store,
                new StubSettingsStore(ActiveSettings()), disabledLlm)
            .GenerateAsync(_ => { }, CancellationToken.None);
        Assert.False(legacyResult.Success);
        Assert.Equal("No usable Internal CIS assessment is available; no brief was saved.", legacyResult.Message);

        var disabled = await new InternalBriefGenerationCommands(
                new InternalRiskQueries(new StubInternalRiskStore(snapshot)), new StubKevStore(), store,
                new StubSettingsStore(ActiveSettings() with { IsActive = false }), disabledLlm)
            .GenerateAsync(_ => { }, CancellationToken.None);
        Assert.Equal("AI is currently disabled in settings.", disabled.Message);

        var failed = await new InternalBriefGenerationCommands(
                new InternalRiskQueries(new StubInternalRiskStore(snapshot)), new StubKevStore(), store,
                new StubSettingsStore(ActiveSettings()), new StubLlm(new LlmChatCompletionResult(false, null, "offline")))
            .GenerateAsync(_ => { }, CancellationToken.None);
        Assert.False(failed.Success);
        Assert.StartsWith("Internal asset correlation failed; no complete brief was saved.", failed.Message);
        Assert.Null(store.SavedInternalBrief);

        var incomplete = await new InternalBriefGenerationCommands(
                new InternalRiskQueries(new StubInternalRiskStore(snapshot)), new StubKevStore(), store,
                new StubSettingsStore(ActiveSettings()),
                new StubLlm(new LlmChatCompletionResult(true, "AI failed to process batch.", null)))
            .GenerateAsync(_ => { }, CancellationToken.None);
        Assert.False(incomplete.Success);
        Assert.StartsWith("Internal asset correlation failed; no complete brief was saved.", incomplete.Message);
        Assert.Null(store.SavedInternalBrief);
    }

    [Fact]
    public async Task WithholdsNarrativeThatContradictsTheCalculatedCisLevel()
    {
        var store = new StubDashboardStore();
        store.SeedInternalBrief("last successful brief");
        var command = new InternalBriefGenerationCommands(
            new InternalRiskQueries(new StubInternalRiskStore(Snapshot("[{\"Identifier\":\"Firewall\"}]", "[]"))),
            new StubKevStore(), store, new StubSettingsStore(ActiveSettings()),
            new StubLlm(
                new LlmChatCompletionResult(true, "Asset correlation map", null),
                new LlmChatCompletionResult(true, "Internal CIS risk level is RED.", null)));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("conflicted with the calculated CIS assessment", result.Message);
        Assert.Equal("last successful brief", store.SavedInternalBrief);
    }

    [Fact]
    public async Task RejectsMatchingCisDiagnosticBlockFromFinalNarrative()
    {
        var store = new StubDashboardStore();
        store.SeedInternalBrief("last successful brief");
        var command = new InternalBriefGenerationCommands(
            new InternalRiskQueries(new StubInternalRiskStore(Snapshot("[{\"Identifier\":\"Firewall\"}]", "[]"))),
            new StubKevStore(), store, new StubSettingsStore(ActiveSettings()),
            new StubLlm(
                new LlmChatCompletionResult(true, "Asset correlation map", null),
                new LlmChatCompletionResult(true,
                    "## Internal CIS Assessment\nScore: 2 | Level: YELLOW | Status: complete\nApplied scoring settings\nC=5 L=3", null)));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("included CIS scoring diagnostics", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", store.SavedInternalBrief);
    }

    private static InternalRiskSnapshotEntry Snapshot(string hardware, string software)
    {
        using var hw = JsonDocument.Parse(hardware);
        using var sw = JsonDocument.Parse(software);
        var now = DateTime.UtcNow;
        var assessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.Internal, 2, "YELLOW", CisRiskAssessmentStatuses.Complete, now,
            [new CisRiskEvidence("article_group", "story-1", "Version-specific match")],
            [new CisRiskComponent("internal", 5, 3, 5, 3, 2, "YELLOW", InputCount: 2,
                QualifyingEventGroupCount: 2, CriticalEventGroupCount: 1, PercentAssetsAtRisk: 50)],
            [new CisRiskAdjustment("internal", "auto", 3, 3, null, null, 0)]);
        var scoringDetails = JsonSerializer.Serialize(
            new InternalRiskScoringDetails(assessment, 2, ["rss:1=current", "cisa_kev=empty"]),
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        return new InternalRiskSnapshotEntry(
            1, now, 2, "YELLOW", 2, 2, 1,
            hw.RootElement.Clone(), sw.RootElement.Clone(), "auto", scoringDetails, assessment);
    }

    private static AiSmtpSettings ActiveSettings() => new(
        "https://llm.example.test", "openai_compatible", true, "test-model", true, 128_000,
        false, null, null, null, null, null, false);

    private sealed class StubInternalRiskStore(InternalRiskSnapshotEntry? snapshot) : IInternalRiskStore
    {
        public Task<InternalRiskAssetInventory> GetAssetInventoryAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new InternalRiskAssetInventory([], []));
        public Task<InternalRiskSnapshotEntry?> GetLatestAsync(CancellationToken cancellationToken) => Task.FromResult(snapshot);
        public Task<IReadOnlyList<InternalRiskHistoryPoint>> GetHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<InternalRiskHistoryPoint>>([]);
        public Task SaveSnapshotAsync(InternalRiskSnapshotEntry snapshot, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubKevStore : ICisaKevStore
    {
        public Task<int> InsertMissingAsync(IReadOnlyList<CisaKevEntry> entries, CancellationToken cancellationToken) =>
            Task.FromResult(0);
        public Task<IReadOnlyList<CisaKevEntry>> GetRecentAsync(int limit, DateTime addedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<CisaKevEntry>>(
                [new CisaKevEntry(1, "CVE-2026-1234", "Palo Alto", "PAN-OS", "Command injection", DateTime.UtcNow, null, null, null)]);
    }

    private sealed class StubDashboardStore : IOperationalDashboardStore
    {
        public string? SavedInternalBrief { get; private set; }
        public void SeedInternalBrief(string content) => SavedInternalBrief = content;
        public Task<DashboardMetrics> GetMetricsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new DashboardMetrics(0, 0, 0, 0));
        public Task RecordMetricSampleAsync(DateTime hourUtc, DashboardMetrics metrics, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardMetricSample>>([]);

        public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(DateTime nowUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardRegionalHazard>>([]);
        public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DailyThreatScoreEntry>>([]);
        public Task<DashboardBriefSnapshot?> GetBriefsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DashboardBriefSnapshot?>(null);
        public Task<bool> SaveUnifiedBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
        public Task<bool> SaveGlobalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
        public Task<bool> SaveInternalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken)
        {
            SavedInternalBrief = content;
            return Task.FromResult(true);
        }
    }

    private sealed class StubSettingsStore(AiSmtpSettings? settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult(settings);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("saved-key");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm(params LlmChatCompletionResult[] responses) : ILlmChatCompletionClient
    {
        public List<(IReadOnlyList<LlmChatMessage> Messages, double Temperature)> Calls { get; } = [];
        public List<LlmProviderSettings> RequestSettings { get; } = [];
        public List<int> TokenBudgets { get; } = [];
        public Task<LlmChatCompletionResult> CompleteAsync(
            LlmProviderSettings settings, IReadOnlyList<LlmChatMessage> messages, double temperature,
            int maxTokens, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Calls.Add((messages, temperature));
            RequestSettings.Add(settings);
            TokenBudgets.Add(maxTokens);
            return Task.FromResult(responses[Calls.Count - 1]);
        }
    }
}
