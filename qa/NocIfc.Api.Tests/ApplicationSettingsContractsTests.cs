using System.Text.Json;
using NocIfc.Api.Contracts;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class ApplicationSettingsContractsTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    public void IntegrationPatchDistinguishesExplicitNullFromOmittedFields()
    {
        var request = JsonSerializer.Deserialize<IntegrationSettingsUpdateRequest>(
            """{"risk_alert_recipients":null,"sap_status_feed_url":"https://tenant.example.com/rss?token=abc"}""",
            WebJson)!;

        var update = request.ToUpdate();

        Assert.Contains("risk_alert_recipients", update.ProvidedFields);
        Assert.Contains("sap_status_feed_url", update.ProvidedFields);
        Assert.DoesNotContain("remedyforce_ticket_email", update.ProvidedFields);
        Assert.Null(update.RiskAlertRecipients);
        Assert.Equal("https://tenant.example.com/rss?token=abc", update.SapStatusFeedUrl);
    }

    [Fact]
    public void IntegrationPatchRejectsUnknownSettingsAndWrongJsonTypes()
    {
        var unknown = JsonSerializer.Deserialize<IntegrationSettingsUpdateRequest>(
            """{"elastic_api_key":"must-not-be-accepted"}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => unknown.ToUpdate());

        var wrongType = JsonSerializer.Deserialize<IntegrationSettingsUpdateRequest>(
            """{"risk_alert_recipients":false}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => wrongType.ToUpdate());
    }

    [Fact]
    public void GisLinksPatchDistinguishesOmittedCredentialFromExplicitNull()
    {
        var link = """{"id":"splice","name":"Splice points","endpointUrl":"https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3","schemaJson":{"sourceWkid":26915,"fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype"},"pointKindValues":{"fixture":"SPLICE_POINT"}}}""";
        var omitted = JsonSerializer.Deserialize<GisLinksUpdateRequest>($"{{\"links\":[{link}]}}", WebJson)!.ToUpdate();
        var explicitNull = JsonSerializer.Deserialize<GisLinksUpdateRequest>($"{{\"links\":[{link}],\"sharedCredentialJson\":null}}", WebJson)!.ToUpdate();
        var configured = JsonSerializer.Deserialize<GisLinksUpdateRequest>($"{{\"links\":[{link}],\"sharedCredentialJson\":{{\"username\":\"noc\"}}}}", WebJson)!.ToUpdate();

        Assert.False(omitted.CredentialProvided);
        Assert.True(explicitNull.CredentialProvided);
        Assert.Null(explicitNull.SharedCredentialJson);
        Assert.True(configured.CredentialProvided);
        Assert.Equal("{\"username\":\"noc\"}", configured.SharedCredentialJson);
        Assert.Equal("GlobalID", JsonDocument.Parse(omitted.Links[0].SchemaJson).RootElement
            .GetProperty("fields").GetProperty("featureId").GetString());
    }

    [Fact]
    public void GisLinksPatchRejectsUnknownFieldsAndNonObjectCredentials()
    {
        var unknown = JsonSerializer.Deserialize<GisLinksUpdateRequest>(
            """{"links":[],"accessToken":"must-not-be-accepted"}""", WebJson)!;
        Assert.Throws<ArgumentException>(() => unknown.ToUpdate());

        var wrongType = JsonSerializer.Deserialize<GisLinksUpdateRequest>(
            """{"links":[],"sharedCredentialJson":"not-an-object"}""", WebJson)!;
        Assert.Throws<ArgumentException>(() => wrongType.ToUpdate());

        var missingLinks = JsonSerializer.Deserialize<GisLinksUpdateRequest>(
            """{"sharedCredentialJson":null}""", WebJson)!;
        Assert.Throws<ArgumentException>(() => missingLinks.ToUpdate());
    }

    [Fact]
    public void GisLinksResponseNeverSerializesCredentialContents()
    {
        var response = new GisLinkSettingsResponse([], SharedCredentialConfigured: true);

        var json = JsonSerializer.Serialize(response, WebJson);

        Assert.Contains("sharedCredentialConfigured", json, StringComparison.Ordinal);
        Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SchedulerPatchRequiresTypedFieldsAndRejectsUnknownOrNullValues()
    {
        var valid = JsonSerializer.Deserialize<SchedulerUpdateRequest>(
            """{"schedule":{"every_value":10,"enabled":true}}""",
            WebJson)!;
        var update = valid.ToUpdate();
        Assert.Equal(10, update.EveryValue);
        Assert.True(update.Enabled);

        var unknown = JsonSerializer.Deserialize<SchedulerUpdateRequest>(
            """{"schedule":{"interval":10}}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => unknown.ToUpdate());

        var nullValue = JsonSerializer.Deserialize<SchedulerUpdateRequest>(
            """{"schedule":{"every_value":null}}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => nullValue.ToUpdate());
    }
}
