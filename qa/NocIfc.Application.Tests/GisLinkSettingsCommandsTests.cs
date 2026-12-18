using System.Text.Json;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class GisLinkSettingsCommandsTests
{
    private const string SpliceEndpoint =
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3";
    private const string CableEndpoint =
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/0";

    [Fact]
    public async Task SavesTwoAllowlistedLinksAndKeepsCredentialsOutOfOrdinaryReads()
    {
        var store = new StubSettingsStore();
        var statuses = new StubStatusStore();
        var commands = new GisLinkSettingsCommands(store, statuses);

        await commands.SaveAsync(ValidUpdate(credentialProvided: true), 7, "operator", CancellationToken.None);
        var savedSettings = await commands.GetAsync(CancellationToken.None);

        Assert.All(savedSettings.Links, link => Assert.Equal(GisLinkStatus.NotVerified, link.Status.Status));
        statuses.SetStatus(new FiberNetworkLinkStatus(
            "splice", GisLinkStatus.Available, null, DateTime.UtcNow, DateTime.UtcNow, "revision-1"));
        var settings = await commands.GetAsync(CancellationToken.None);

        Assert.Equal(2, settings.Links.Count);
        Assert.Equal(SpliceEndpoint, settings.Links[0].EndpointUrl);
        Assert.True(settings.Links[0].IsEnabled);
        Assert.Equal(GisLinkStatus.Available, settings.Links[0].Status.Status);
        Assert.Equal(GisLinkStatus.NotVerified, settings.Links[1].Status.Status);
        Assert.True(settings.SharedCredentialConfigured);
        Assert.DoesNotContain("secret", JsonSerializer.Serialize(settings), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(7, store.ActorUserId);
        Assert.True(store.CredentialProvided);
        Assert.Contains("gis_links_json", store.ChangedFields);
        Assert.Contains("gis_credential_json", store.ChangedFields);
    }

    [Theory]
    [InlineData("http://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3")]
    [InlineData("https://user:secret@gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3")]
    [InlineData("https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3?f=json")]
    [InlineData("https://127.0.0.1/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3")]
    [InlineData("https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/2")]
    public async Task RejectsEndpointsOutsideTheExactV1Allowlist(string endpoint)
    {
        var commands = new GisLinkSettingsCommands(new StubSettingsStore(), new StubStatusStore());
        var update = ValidUpdate(credentialProvided: false) with
        {
            Links = [ValidUpdate(false).Links[0] with { EndpointUrl = endpoint }],
        };

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            update, 7, "operator", CancellationToken.None));
    }

    [Fact]
    public async Task RejectsDuplicateEndpointsAndInvalidSchemaMappings()
    {
        var commands = new GisLinkSettingsCommands(new StubSettingsStore(), new StubStatusStore());
        var point = ValidUpdate(false).Links[0];

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            ValidUpdate(false) with { Links = [point, point with { Id = "duplicate-endpoint" }] },
            7, "operator", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            ValidUpdate(false) with { Links = [point with { SchemaJson = "{invalid}" }] },
            7, "operator", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            ValidUpdate(false) with
            {
                Links = [point with
                {
                    SchemaJson = """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype"},"pointKindValues":{"10":"UNKNOWN"}}""",
                }],
            },
            7, "operator", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            ValidUpdate(false) with { SharedCredentialJson = "[]", CredentialProvided = true },
            7, "operator", CancellationToken.None));
    }

    [Fact]
    public async Task RequiresTheAuthoritativeCableMetersField()
    {
        var commands = new GisLinkSettingsCommands(new StubSettingsStore(), new StubStatusStore());
        var cable = ValidUpdate(false).Links[1] with
        {
            SchemaJson = """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","spanId":"Span_ID","displayName":"Span_ID","measuredLengthM":"Kilometers"}}""",
        };

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            ValidUpdate(false) with { Links = [cable] }, 7, "operator", CancellationToken.None));
    }

    private static GisLinkSettingsUpdate ValidUpdate(bool credentialProvided) => new(
        [
            new GisLinkDefinition("splice", "Splice points", SpliceEndpoint,
                """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype"},"pointKindValues":{"synthetic-splice":"SPLICE_POINT","synthetic-handhole":"HANDHOLE"}}"""),
            new GisLinkDefinition("cable", "Cable spans", CableEndpoint,
                """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","spanId":"Span_ID","displayName":"Span_ID","measuredLengthM":"meters"}}"""),
        ],
        credentialProvided ? """{"username":"noc","password":"secret"}""" : null,
        credentialProvided);

    private sealed class StubSettingsStore : IOperationalIntegrationSettingsStore
    {
        public GisLinkSettingsStorage Stored { get; private set; } = new(null, false);
        public string? CredentialJson { get; private set; }
        public int ActorUserId { get; private set; }
        public bool CredentialProvided { get; private set; }
        public string[] ChangedFields { get; private set; } = [];

        public Task<OperationalIntegrationSettings> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new OperationalIntegrationSettings("", "", "", "", "", "", false, true, "", 15, 500, "", "", "", new Dictionary<string, string>()));

        public Task<ElasticClientSettings> GetElasticClientSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ElasticClientSettings("", "", true, "", 15, 500));

        public Task SaveAsync(OperationalIntegrationSettingsUpdate update, int actorUserId, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<GisLinkSettingsStorage> GetGisLinkSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Stored);

        public Task<string?> GetGisCredentialJsonAsync(CancellationToken cancellationToken) =>
            Task.FromResult(CredentialJson);

        public Task SaveGisLinkSettingsAsync(
            string linksJson,
            string? credentialJson,
            bool credentialProvided,
            string updatedBy,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            Stored = new GisLinkSettingsStorage(linksJson, credentialProvided ? credentialJson is not null : Stored.SharedCredentialConfigured);
            if (credentialProvided)
            {
                CredentialJson = credentialJson;
            }
            ActorUserId = actorUserId;
            CredentialProvided = credentialProvided;
            ChangedFields = credentialProvided ? ["gis_links_json", "gis_credential_json"] : ["gis_links_json"];
            return Task.CompletedTask;
        }
    }

    private sealed class StubStatusStore : IGisLinkStatusStore
    {
        private readonly Dictionary<string, FiberNetworkLinkStatus> statuses = new(StringComparer.Ordinal);

        public IReadOnlyList<FiberNetworkLinkStatus> GetStatuses(IEnumerable<string> linkIds) =>
            linkIds.Distinct(StringComparer.Ordinal)
                .Select(id => statuses.TryGetValue(id, out var status)
                    ? status
                    : new FiberNetworkLinkStatus(id, GisLinkStatus.NotVerified, null, null, null, null))
                .ToArray();

        public void SetStatus(FiberNetworkLinkStatus status) => statuses[status.LinkId] = status;
        public void Reset(string linkId) => statuses.Remove(linkId);
    }
}
