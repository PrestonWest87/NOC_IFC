using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class OperationalIntegrationSettingsCommandsTests
{
    [Fact]
    public async Task NormalizesRecipientsAndSapFeedUrlBeforeSaving()
    {
        var store = new StubStore();
        var commands = new OperationalIntegrationSettingsCommands(store);
        var update = new OperationalIntegrationSettingsUpdate(
            " Security@example.com; security@example.com, noc@example.com ",
            null, null, null, null, null, null,
            " https://tenant.example.com/status/rss?token=abc ",
            new HashSet<string>(["risk_alert_recipients", "sap_status_feed_url"], StringComparer.Ordinal));

        await commands.SaveAsync(update, 7, CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("Security@example.com, security@example.com, noc@example.com", store.Saved.RiskAlertRecipients);
        Assert.Equal("https://tenant.example.com/status/rss?token=abc", store.Saved.SapStatusFeedUrl);
        Assert.Equal(7, store.ActorUserId);
    }

    [Fact]
    public async Task PreservesNullAsAnExplicitResetAndRejectsInvalidOverrides()
    {
        var store = new StubStore();
        var commands = new OperationalIntegrationSettingsCommands(store);
        var reset = new OperationalIntegrationSettingsUpdate(
            null, null, null, null, null, null, null, null,
            new HashSet<string>(["risk_alert_recipients"], StringComparer.Ordinal));
        await commands.SaveAsync(reset, 7, CancellationToken.None);
        Assert.Contains("risk_alert_recipients", store.Saved!.ProvidedFields);
        Assert.Null(store.Saved.RiskAlertRecipients);

        var invalidRecipients = reset with { RiskAlertRecipients = "bad-address" };
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(invalidRecipients, 7, CancellationToken.None));

        var sapFeed = reset with { SapStatusFeedUrl = " https://tenant.example.com/status/rss?token=abc " };
        await commands.SaveAsync(sapFeed with
        {
            ProvidedFields = new HashSet<string>(["sap_status_feed_url"], StringComparer.Ordinal),
        }, 7, CancellationToken.None);
        Assert.Equal("https://tenant.example.com/status/rss?token=abc", store.Saved!.SapStatusFeedUrl);
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            sapFeed with
            {
                SapStatusFeedUrl = "https://user:secret@tenant.example.com/rss",
                ProvidedFields = new HashSet<string>(["sap_status_feed_url"], StringComparer.Ordinal),
            }, 7, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            sapFeed with
            {
                SapStatusFeedUrl = "file:///etc/passwd",
                ProvidedFields = new HashSet<string>(["sap_status_feed_url"], StringComparer.Ordinal),
            }, 7, CancellationToken.None));

        var retiredElasticSetting = reset with
        {
            ProvidedFields = new HashSet<string>(["elastic_url"], StringComparer.Ordinal),
        };
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(retiredElasticSetting, 7, CancellationToken.None));
    }

    private sealed class StubStore : IOperationalIntegrationSettingsStore
    {
        public OperationalIntegrationSettingsUpdate? Saved { get; private set; }
        public int ActorUserId { get; private set; }

        public Task<OperationalIntegrationSettings> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new OperationalIntegrationSettings(
                "", "", "", "", "", "", "", "",
                new Dictionary<string, string>()));

        public Task SaveAsync(
            OperationalIntegrationSettingsUpdate update,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            Saved = update;
            ActorUserId = actorUserId;
            return Task.CompletedTask;
        }

        public Task<GisLinkSettingsStorage> GetGisLinkSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new GisLinkSettingsStorage(null, false));

        public Task<string?> GetGisCredentialJsonAsync(CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task SaveGisLinkSettingsAsync(string linksJson, string? credentialJson, bool credentialProvided, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }
}
