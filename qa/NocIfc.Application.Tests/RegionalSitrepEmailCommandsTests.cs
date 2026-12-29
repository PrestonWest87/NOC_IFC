using System.Text;
using System.Text.Json;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Features.Email;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RegionalSitrepEmailCommandsTests
{
    [Fact]
    public async Task ExecutiveSitrepIsBuiltOnTheServerWithEncodedTextAndSafeAttachments()
    {
        var sender = new StubEmailSender();
        var analytics = JsonDocument.Parse("""
            {"total_sites": 40, "at_risk_sites": 4, "highest_risk": "<b>ENH</b>",
             "district_distribution": [{"District": "=HYPERLINK(\"x\")", "Count": 3}, {"District": "Empty", "Count": 0}],
             "nws_distribution": [{"NWS Alert": "Tornado <Warning>", "Count": 2}, {"NWS Alert": "None", "Count": 9}]}
            """).RootElement;

        var result = await new RegionalSitrepEmailCommands(sender).SendExecutiveSitrepAsync(
            "a@example.com; b@example.com", analytics, 1, "**Storms**", "<script>x</script>", CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("a@example.com, b@example.com", sender.Recipient);
        Assert.Contains("<b>Assets at Risk:</b> 4 (10%)", sender.Body);
        Assert.Contains("&lt;b&gt;ENH&lt;/b&gt;", sender.Body);
        Assert.Contains("Tornado &lt;Warning&gt;", sender.Body);
        Assert.DoesNotContain("<script>", sender.Body);
        Assert.DoesNotContain("Empty", sender.Body);
        var csv = Encoding.UTF8.GetString(sender.Attachments.Single(attachment => attachment.FileName == "weather-breakdown.csv").Content);
        Assert.Contains("District,\"'=HYPERLINK(\"\"x\"\")\",3", csv);
        var svg = Encoding.UTF8.GetString(sender.Attachments.Single(attachment => attachment.FileName == "weather-posture.svg").Content);
        Assert.Contains("Tornado &lt;Warning&gt;", svg);
        Assert.DoesNotContain(">None<", svg);
    }

    [Fact]
    public async Task ForecastSitrepIncludesSelectedDayPriorityChartsAndSignificantHatchMetrics()
    {
        var sender = new StubEmailSender();
        var report = ForecastMetrics();

        var result = await new RegionalSitrepEmailCommands(sender).SendForecastDaySitrepAsync(
            "ops@example.test", "2026-07-12", report, "**Storm-focused brief**", "<script>unsafe</script>", CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("ops@example.test", sender.Recipient);
        Assert.Equal("Selected-Day Weather Outlook — 2026-07-12", sender.Subject);
        Assert.Contains("Forecast coverage by priority", sender.Body);
        Assert.Contains("Average peak precipitation chance by priority", sender.Body);
        Assert.Contains("Forecast-text condition mentions by priority", sender.Body);
        Assert.Contains("SPC significant-event hatch matches by priority", sender.Body);
        Assert.Contains("Selected site-type breakdowns", sender.Body);
        Assert.Contains("Forecast coverage by selected site type", sender.Body);
        Assert.Contains("Sites with nonzero precipitation chance by selected site type", sender.Body);
        Assert.Contains("SPC site matches by selected type · Day 1", sender.Body);
        Assert.Contains("SPC highest published probability by selected site type", sender.Body);
        Assert.Contains("SCADA", sender.Body);
        Assert.Contains("Tornado", sender.Body);
        Assert.Contains("5%", sender.Body);
        Assert.Contains("within 25 miles", sender.Body);
        Assert.DoesNotContain("Highest daytime forecast", sender.Body);
        Assert.DoesNotContain("Lowest overnight forecast", sender.Body);
        Assert.DoesNotContain("<script>", sender.Body);
    }

    [Fact]
    public async Task RejectsTooManyRecipientsOrHazardRowsBeforeSending()
    {
        var sender = new StubEmailSender();
        var commands = new RegionalSitrepEmailCommands(sender);
        var tooMany = string.Join(",", Enumerable.Range(1, 21).Select(index => $"user{index}@example.com"));
        var rows = Enumerable.Range(1, 51).Select(index => new HazardSitrepSite($"Site {index}", "P1", "Hail", "Warning")).ToArray();

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SendHazardSitrepAsync(tooMany, [], CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SendHazardSitrepAsync("", [], CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SendHazardSitrepAsync("a@example.com", rows, CancellationToken.None));
        Assert.Null(sender.Recipient);

        await commands.SendHazardSitrepAsync("a@example.com", [new("<i>North</i>", "P1", "Hail", "Warning")], CancellationToken.None);
        Assert.Contains("&lt;i&gt;North&lt;/i&gt;", sender.Body);
    }

    [Fact]
    public async Task HazardSitrepShowsItsSiteTypeScopeAndAvoidsClaimingConfirmedImpact()
    {
        var sender = new StubEmailSender();
        var commands = new RegionalSitrepEmailCommands(sender);
        var sites = new[]
        {
            new HazardSitrepSite("<North>", "P1", "[AR] Tornado Warning", "Warning", "Generation Station", "North"),
        };

        var result = await commands.SendHazardSitrepAsync(
            "ops@example.test", sites, ["Generation Station"], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("Regional Grid Weather & Hazard Situation Report", sender.Subject);
        Assert.Contains("Site-type scope:</b> Generation Station", sender.Body);
        Assert.Contains("&lt;North&gt;", sender.Body);
        Assert.Contains("Generation Station", sender.Body);
        Assert.Contains("North", sender.Body);
        Assert.Contains("does not confirm facility damage, outage, or operational impact", sender.Body);
        Assert.DoesNotContain("URGENT", sender.Body, StringComparison.OrdinalIgnoreCase);
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SendHazardSitrepAsync(
            "ops@example.test", sites, ["SCADA"], CancellationToken.None));
    }

    private static JsonElement ForecastMetrics()
    {
        var priorities = new[] { "P1", "P2", "P3", "P4", "P5", "Other" };
        var tornadoCounts = priorities.Select((priority, index) => new
        {
            priority,
            probability_site_count = index == 0 ? 1 : 0,
            maximum_probability = index == 0 ? (double?)5 : null,
            significant_hatch_site_count = index == 0 ? 1 : 0,
        }).ToArray();
        var emptyHazardCounts = priorities.Select(priority => new
        {
            priority,
            probability_site_count = 0,
            maximum_probability = (double?)null,
            significant_hatch_site_count = 0,
        }).ToArray();
        using var report = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            site_count = 6,
            forecasted_site_count = 6,
            precipitation_site_count = 1,
            average_peak_precipitation = 30,
            priority_breakdown = priorities.Select((priority, index) => new
            {
                priority,
                site_count = 1,
                coordinate_site_count = 1,
                forecasted_site_count = 1,
                precipitation_site_count = index == 0 ? 1 : 0,
                average_peak_precipitation = index == 0 ? (double?)30 : null,
            }).ToArray(),
            condition_mentions = new[]
            {
                new
                {
                    label = "Storm mentions",
                    count = 1,
                    by_priority = priorities.Select((priority, index) => new { priority, count = index == 0 ? 1 : 0 }).ToArray(),
                },
            },
            spc = new
            {
                day_index = 1,
                status = "current",
                categorical_status = "current",
                coordinate_site_count = 6,
                categorical = new[]
                {
                    new { category = "ENH", site_count = 1, by_priority = priorities.Select((priority, index) => new { priority, count = index == 0 ? 1 : 0 }).ToArray() },
                    new { category = "None", site_count = 5, by_priority = priorities.Select((priority, index) => new { priority, count = index == 0 ? 0 : 1 }).ToArray() },
                },
                hazards = new[]
                {
                    new
                    {
                        name = "Tornado", status = "current", probability_site_count = 1,
                        maximum_probability = (double?)5, significant_hatch_site_count = 1, by_priority = tornadoCounts,
                    },
                    new
                    {
                        name = "Hail", status = "empty", probability_site_count = 0,
                        maximum_probability = (double?)null, significant_hatch_site_count = 0, by_priority = emptyHazardCounts,
                    },
                    new
                    {
                        name = "Wind", status = "empty", probability_site_count = 0,
                        maximum_probability = (double?)null, significant_hatch_site_count = 0, by_priority = emptyHazardCounts,
                    },
                },
            },
            site_type_breakdowns = new[]
            {
                new
                {
                    site_type = "SCADA",
                    site_count = 1,
                    coordinate_site_count = 1,
                    forecasted_site_count = 1,
                    precipitation_site_count = 1,
                    average_peak_precipitation = (double?)30,
                    condition_mentions = new[] { new { label = "Storm mentions", count = 1 } },
                    spc = new
                    {
                        day_index = 1,
                        status = "current",
                        categorical_status = "current",
                        coordinate_site_count = 1,
                        categorical = new[] { new { category = "ENH", site_count = 1 } },
                        hazards = new[]
                        {
                            new
                            {
                                name = "Tornado", status = "current", probability_site_count = 1,
                                maximum_probability = (double?)5, significant_hatch_site_count = 1,
                            },
                            new
                            {
                                name = "Hail", status = "empty", probability_site_count = 0,
                                maximum_probability = (double?)null, significant_hatch_site_count = 0,
                            },
                            new
                            {
                                name = "Wind", status = "empty", probability_site_count = 0,
                                maximum_probability = (double?)null, significant_hatch_site_count = 0,
                            },
                        },
                    },
                },
            },
        }));
        return report.RootElement.Clone();
    }

    private sealed class StubEmailSender : IEmailSender
    {
        public string? Recipient { get; private set; }
        public string? Subject { get; private set; }
        public string Body { get; private set; } = "";
        public IReadOnlyList<EmailAttachment> Attachments { get; private set; } = [];

        public Task<EmailSendResult> SendPlainTextAsync(string recipientOverride, string subject, string body, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<EmailSendResult> SendHtmlAsync(string recipientOverride, string subject, string body, CancellationToken cancellationToken) =>
            SendHtmlWithAttachmentsAsync(recipientOverride, subject, body, [], cancellationToken);

        public Task<EmailSendResult> SendHtmlWithAttachmentsAsync(
            string recipientOverride, string subject, string body, IReadOnlyList<EmailAttachment> attachments,
            CancellationToken cancellationToken)
        {
            Recipient = recipientOverride;
            Subject = subject;
            Body = body;
            Attachments = attachments;
            return Task.FromResult(new EmailSendResult(true, "sent"));
        }
    }
}
