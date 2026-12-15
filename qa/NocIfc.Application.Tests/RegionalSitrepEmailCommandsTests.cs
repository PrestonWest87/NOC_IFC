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

    private sealed class StubEmailSender : IEmailSender
    {
        public string? Recipient { get; private set; }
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
            Body = body;
            Attachments = attachments;
            return Task.FromResult(new EmailSendResult(true, "sent"));
        }
    }
}
