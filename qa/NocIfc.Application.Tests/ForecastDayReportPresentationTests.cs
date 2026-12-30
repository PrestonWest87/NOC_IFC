using System.Text.Json;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Email;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ForecastDayReportPresentationTests
{
    [Fact]
    public async Task PlacesBriefAndNotesBeforeChartsAndLabelsSelectedScope()
    {
        var sender = new StubEmailSender();
        using var report = ForecastMetrics(includeSelectedType: true);

        await new RegionalSitrepEmailCommands(sender).SendForecastDaySitrepAsync(
            "ops@example.test",
            "2026-07-12",
            report.RootElement,
            "## Selected-type assessment\nSCADA coverage is complete.",
            "Coordinate maintenance planning with the forecast window.",
            CancellationToken.None);

        var brief = sender.Body.IndexOf("Selected-day AI brief", StringComparison.Ordinal);
        var notes = sender.Body.IndexOf("Analyst notes", StringComparison.Ordinal);
        var firstChart = sender.Body.IndexOf("Forecast coverage by priority", StringComparison.Ordinal);

        Assert.Contains("Selected site types only: SCADA", sender.Body);
        Assert.True(brief >= 0 && brief < firstChart);
        Assert.True(notes >= 0 && notes < firstChart);
        Assert.Contains("SCADA coverage is complete.", sender.Body);
        Assert.Contains("Coordinate maintenance planning", sender.Body);
    }

    [Fact]
    public async Task ExecutiveWeatherReportUsesPlainLanguageAggregatesWithoutSiteDetails()
    {
        using var analytics = JsonDocument.Parse("""
            {
              "total_sites": 12,
              "at_risk_sites": 4,
              "highest_risk": "Tornado Warning",
              "nws_distribution": [
                { "NWS Alert": "WARNING", "count": 1 },
                { "NWS Alert": "WATCH", "count": 2 },
                { "NWS Alert": "None", "count": 9 }
              ],
              "district_distribution": [{ "District": "North", "Count": 3 }]
            }
            """);
        using var forecast = ForecastMetrics(includeSelectedType: true);
        var llm = new StubLlm();
        var command = new ExecutiveWeatherBriefCommands(new StubSettingsStore(), llm);

        await command.GenerateAsync(
            analytics.RootElement,
            1,
            CancellationToken.None,
            "2026-07-12",
            forecast.RootElement);

        var prompt = Assert.IsType<string>(llm.Messages![1].Content);
        Assert.Contains("## Key message", prompt);
        Assert.Contains("plain language", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Facilities with forecast data: 1 of 1", prompt);
        Assert.Contains("35%", prompt);
        Assert.Contains("National Weather Service warnings: 1", prompt);
        Assert.Contains("keyword indicators", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SCADA", prompt);
        Assert.DoesNotContain("North", prompt);
        Assert.DoesNotContain("site_type", prompt);
        Assert.DoesNotContain("district_distribution", prompt);
    }

    [Fact]
    public async Task LabelsUnfilteredSitrepAsAllAuthorizedSiteTypes()
    {
        var sender = new StubEmailSender();
        using var report = ForecastMetrics(includeSelectedType: false);

        await new RegionalSitrepEmailCommands(sender).SendForecastDaySitrepAsync(
            "ops@example.test", "2026-07-12", report.RootElement, null, null, CancellationToken.None);

        Assert.Contains("Report scope:</b> All authorized site types", sender.Body);
    }

    [Fact]
    public async Task RequestsDetailedMarkdownBriefScopedToSelectedTypes()
    {
        using var report = ForecastMetrics(includeSelectedType: true);
        var llm = new StubLlm();
        var command = new ExecutiveWeatherBriefCommands(new StubSettingsStore(), llm);

        await command.GenerateForecastDayAsync("2026-07-12", report.RootElement, CancellationToken.None);

        var prompt = Assert.IsType<string>(llm.Messages![1].Content);
        Assert.Contains("Aggregate metrics are filtered to these types.", prompt);
        Assert.Contains("SCADA", prompt);
        Assert.Contains("# Weather Outlook — 2026-07-12", prompt);
        Assert.Contains("## Site-Type Assessment", prompt);
        Assert.Contains("supplied metrics warrant more analysis", prompt);
        Assert.Contains("Do not discuss", prompt);
        Assert.DoesNotContain("max_high", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("min_low", prompt, StringComparison.OrdinalIgnoreCase);
    }

    private static JsonDocument ForecastMetrics(bool includeSelectedType)
    {
        var priorities = new[] { "P1", "P2", "P3", "P4", "P5", "Other" };
        var rows = priorities.Select(priority => new
        {
            priority,
            site_count = priority == "P1" ? 1 : 0,
            coordinate_site_count = priority == "P1" ? 1 : 0,
            forecasted_site_count = priority == "P1" ? 1 : 0,
            precipitation_site_count = priority == "P1" ? 1 : 0,
            average_peak_precipitation = priority == "P1" ? (double?)35 : null,
        }).ToArray();

        return JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            site_count = 1,
            forecasted_site_count = 1,
            precipitation_site_count = 1,
            average_peak_precipitation = (double?)35,
            priority_breakdown = rows,
            condition_mentions = Array.Empty<object>(),
            spc = (object?)null,
            site_type_breakdowns = includeSelectedType
                ? new[]
                {
                    new
                    {
                        site_type = "SCADA",
                        site_count = 1,
                        coordinate_site_count = 1,
                        forecasted_site_count = 1,
                        precipitation_site_count = 1,
                        average_peak_precipitation = (double?)35,
                        condition_mentions = Array.Empty<object>(),
                        spc = (object?)null,
                    },
                }
                : [],
        }));
    }

    private sealed class StubEmailSender : IEmailSender
    {
        public string Body { get; private set; } = "";

        public Task<EmailSendResult> SendPlainTextAsync(
            string recipientOverride, string subject, string body, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<EmailSendResult> SendHtmlAsync(
            string recipientOverride, string subject, string body, CancellationToken cancellationToken)
        {
            Body = body;
            return Task.FromResult(new EmailSendResult(true, "sent"));
        }

        public Task<EmailSendResult> SendHtmlWithAttachmentsAsync(
            string recipientOverride,
            string subject,
            string body,
            IReadOnlyList<EmailAttachment> attachments,
            CancellationToken cancellationToken)
        {
            Body = body;
            return Task.FromResult(new EmailSendResult(true, "sent"));
        }
    }

    private sealed class StubSettingsStore : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult<AiSmtpSettings?>(new AiSmtpSettings(
                "https://llm.example.test", "openai_compatible", true, "test-model", true, 8192,
                false, null, null, null, null, null, false));

        public Task<string> GetSavedLlmApiKeyForProviderAsync(
            string provider, CancellationToken cancellationToken) => Task.FromResult("saved-key");

        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class StubLlm : ILlmChatCompletionClient
    {
        public IReadOnlyList<LlmChatMessage>? Messages { get; private set; }

        public Task<LlmChatCompletionResult> CompleteAsync(
            LlmProviderSettings settings,
            IReadOnlyList<LlmChatMessage> messages,
            double temperature,
            int maxTokens,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            Messages = messages;
            return Task.FromResult(new LlmChatCompletionResult(true, "Structured weather brief.", null));
        }
    }
}
