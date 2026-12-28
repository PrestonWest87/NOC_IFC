using System.Text.Json;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RegionalEmptyLengthRetryTests
{
    [Fact]
    public async Task ExecutiveBriefUsesTheProviderMaximumAndDoesNotRetryForMoreTokens()
    {
        using var analytics = JsonDocument.Parse("""
            {"total_sites":12,"at_risk_sites":4,"highest_risk":"Warning","district_distribution":[]}
            """);
        var llm = new SequenceLlm(
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response.", "length"));
        var command = new ExecutiveWeatherBriefCommands(
            ActiveSettings(globalThinking: true, regionalThinking: false), llm);

        var result = await command.GenerateAsync(analytics.RootElement, 2, CancellationToken.None);

        Assert.Contains("AI REQUEST ERROR", result, StringComparison.Ordinal);
        Assert.Equal(new[] { LlmModelTokenLimits.BaselineMaxOutputTokens }, llm.TokenBudgets);
        Assert.Single(llm.RequestSettings);
        Assert.False(llm.RequestSettings[0].EnableThinking);
    }

    [Fact]
    public async Task SelectedDayBriefUsesTheProviderMaximumAndDoesNotRetryForMoreTokens()
    {
        var priorities = new[] { "P1", "P2", "P3", "P4", "P5", "Other" };
        using var forecast = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            site_count = 0,
            forecasted_site_count = 0,
            precipitation_site_count = 0,
            average_peak_precipitation = (double?)null,
            priority_breakdown = priorities.Select(priority => new
            {
                priority,
                site_count = 0,
                coordinate_site_count = 0,
                forecasted_site_count = 0,
                precipitation_site_count = 0,
                average_peak_precipitation = (double?)null,
            }),
            condition_mentions = Array.Empty<object>(),
            spc = (object?)null,
            site_type_breakdowns = Array.Empty<object>(),
        }));
        var llm = new SequenceLlm(
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response.", "length"));
        var command = new ExecutiveWeatherBriefCommands(
            ActiveSettings(globalThinking: true, regionalThinking: false), llm);

        var result = await command.GenerateForecastDayAsync(
            "2026-12-21", forecast.RootElement, CancellationToken.None);

        Assert.Contains("AI REQUEST ERROR", result, StringComparison.Ordinal);
        Assert.Equal(new[] { LlmModelTokenLimits.BaselineMaxOutputTokens }, llm.TokenBudgets);
        Assert.Single(llm.RequestSettings);
        Assert.False(llm.RequestSettings[0].EnableThinking);
    }

    [Fact]
    public async Task HazardBriefUsesACompactPromptButDoesNotExceedTheProviderMaximum()
    {
        using var analytics = JsonDocument.Parse(
            """{"total_sites":1,"at_risk_sites":1,"highest_risk":"Warning"}""");
        using var intersections = JsonDocument.Parse("""
            [{"site":"North Generating Station","priority":"P1","district":"North","site_type":"Generation Station","hazard":"Tornado Warning","severity":"Warning","effective":"","expires":""}]
            """);
        var llm = new SequenceLlm(
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response.", "length"),
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response.", "length"),
            new LlmChatCompletionResult(true, "Recovered hazard brief.", null, "stop"));
        var command = new ExecutiveWeatherBriefCommands(
            ActiveSettings(globalThinking: true, regionalThinking: false), llm);

        var result = await command.GenerateHazardWeatherBriefAsync(
            analytics.RootElement, intersections.RootElement, 1, CancellationToken.None);

        Assert.Contains("AI REQUEST ERROR", result, StringComparison.Ordinal);
        Assert.Equal(
            new[] { LlmModelTokenLimits.BaselineMaxOutputTokens, LlmModelTokenLimits.BaselineMaxOutputTokens },
            llm.TokenBudgets);
        Assert.Equal(2, llm.Calls);
        Assert.All(llm.RequestSettings, settings => Assert.False(settings.EnableThinking));
    }

    private static IAiSmtpSettingsStore ActiveSettings(bool? globalThinking, bool? regionalThinking) =>
        new StubSettingsStore(new AiSmtpSettings(
            "https://llm.example.test", "vllm", true, "test-model", true, 200_000,
            false, null, null, null, null, null, false,
            LlmEnableThinking: globalThinking,
            LlmRegionalWeatherBriefEnableThinking: regionalThinking));

    private sealed class StubSettingsStore(AiSmtpSettings settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(settings);

        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) =>
            Task.FromResult("saved-key");

        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class SequenceLlm(params LlmChatCompletionResult[] completions) : ILlmChatCompletionClient
    {
        private readonly Queue<LlmChatCompletionResult> results = new(completions);

        public int Calls { get; private set; }
        public List<int> TokenBudgets { get; } = [];
        public List<LlmProviderSettings> RequestSettings { get; } = [];

        public Task<LlmChatCompletionResult> CompleteAsync(
            LlmProviderSettings settings,
            IReadOnlyList<LlmChatMessage> messages,
            double temperature,
            int maxTokens,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            Calls++;
            TokenBudgets.Add(maxTokens);
            RequestSettings.Add(settings);
            return Task.FromResult(results.Dequeue());
        }
    }
}
