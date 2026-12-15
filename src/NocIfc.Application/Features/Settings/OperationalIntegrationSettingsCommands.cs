using System.Text.Json;
using System.Text.Json.Serialization;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Application.Features.Settings;

public sealed record IntegrationEnvironmentSettings(
    string RiskAlertRecipients,
    string RemedyforceTicketEmail,
    string NocNotifyEmail,
    string NocOnpageEmail,
    string ItnetworkOnpageEmail,
    string ElasticUrl,
    string ElasticApiKey,
    bool ElasticVerifyCerts,
    string? ElasticCaCerts,
    double ElasticRequestTimeout,
    int ElasticMaxResults,
    string? CrimeAlertSms,
    string? CrimeAlertEmail,
    string SapStatusFeedUrl);

public sealed record OperationalIntegrationSettings(
    string RiskAlertRecipients,
    string RemedyforceTicketEmail,
    string NocNotifyEmail,
    string NocOnpageEmail,
    string ItnetworkOnpageEmail,
    string ElasticUrl,
    bool ElasticApiKeyConfigured,
    bool ElasticVerifyCerts,
    string ElasticCaCerts,
    double ElasticRequestTimeout,
    int ElasticMaxResults,
    string CrimeAlertSms,
    string CrimeAlertEmail,
    string SapStatusFeedUrl,
    IReadOnlyDictionary<string, string> Sources);

public sealed record ElasticClientSettings(
    string Endpoint,
    string ApiKey,
    bool VerifyCertificates,
    string CaCertificates,
    double RequestTimeoutSeconds,
    int MaxResults);

public sealed record OperationalIntegrationSettingsUpdate(
    string? RiskAlertRecipients,
    string? RemedyforceTicketEmail,
    string? NocNotifyEmail,
    string? NocOnpageEmail,
    string? ItnetworkOnpageEmail,
    string? ElasticUrl,
    string? ElasticApiKey,
    bool? ElasticVerifyCerts,
    string? ElasticCaCerts,
    double? ElasticRequestTimeout,
    int? ElasticMaxResults,
    string? CrimeAlertSms,
    string? CrimeAlertEmail,
    string? SapStatusFeedUrl,
    IReadOnlySet<string> ProvidedFields);

public sealed record GisLinkDefinition(string Id, string Name, string EndpointUrl, string SchemaJson);

public sealed record GisLinkSettingsStorage(string? LinksJson, bool SharedCredentialConfigured);

public sealed record GisLinkSettingsUpdate(
    IReadOnlyList<GisLinkDefinition> Links,
    string? SharedCredentialJson,
    bool CredentialProvided);

public sealed record GisLinkSettingsEntry(
    string Id,
    string Name,
    string EndpointUrl,
    string SchemaJson,
    bool IsEnabled,
    FiberNetworkLinkStatus Status);

public sealed record GisLinkSettingsView(
    IReadOnlyList<GisLinkSettingsEntry> Links,
    bool SharedCredentialConfigured);

public sealed class OperationalIntegrationSettingsCommands(IOperationalIntegrationSettingsStore settings)
{
    private static readonly string[] TextLimits =
    [
        "risk_alert_recipients:5000", "remedyforce_ticket_email:2000", "noc_notify_email:2000",
        "noc_onpage_email:2000", "itnetwork_onpage_email:2000", "elastic_url:2048",
        "elastic_api_key:4096", "elastic_ca_certs:2048", "crime_alert_sms:2000", "crime_alert_email:2000", "sap_status_feed_url:2048",
    ];

    public Task<OperationalIntegrationSettings> GetAsync(CancellationToken cancellationToken) =>
        settings.GetAsync(cancellationToken);

    public async Task SaveAsync(
        OperationalIntegrationSettingsUpdate update,
        int actorUserId,
        CancellationToken cancellationToken)
    {
        var allowed = TextLimits.Select(value => value[..value.IndexOf(':')])
            .Append("elastic_verify_certs")
            .Append("elastic_request_timeout")
            .Append("elastic_max_results")
            .ToHashSet(StringComparer.Ordinal);
        if (update.ProvidedFields.Count == 0)
        {
            throw new ArgumentException("Provide at least one integration setting.");
        }
        var unknown = update.ProvidedFields.Where(field => !allowed.Contains(field)).Order().FirstOrDefault();
        if (unknown is not null)
        {
            throw new ArgumentException($"Unsupported integration setting: {unknown}");
        }

        var normalized = update with
        {
            RiskAlertRecipients = NormalizeRecipients(update.RiskAlertRecipients, "risk_alert_recipients"),
            RemedyforceTicketEmail = NormalizeRecipients(update.RemedyforceTicketEmail, "remedyforce_ticket_email"),
            NocNotifyEmail = NormalizeRecipients(update.NocNotifyEmail, "noc_notify_email"),
            NocOnpageEmail = NormalizeRecipients(update.NocOnpageEmail, "noc_onpage_email"),
            ItnetworkOnpageEmail = NormalizeRecipients(update.ItnetworkOnpageEmail, "itnetwork_onpage_email"),
            CrimeAlertSms = NormalizeRecipients(update.CrimeAlertSms, "crime_alert_sms"),
            CrimeAlertEmail = NormalizeRecipients(update.CrimeAlertEmail, "crime_alert_email"),
            ElasticUrl = NormalizeElasticUrl(update.ElasticUrl),
            SapStatusFeedUrl = NormalizeFeedUrl(update.SapStatusFeedUrl),
            ElasticApiKey = TrimBounded(update.ElasticApiKey, "elastic_api_key", 4096),
            ElasticCaCerts = TrimBounded(update.ElasticCaCerts, "elastic_ca_certs", 2048),
        };
        CheckLength(normalized.RiskAlertRecipients, "risk_alert_recipients", 5000);
        CheckLength(normalized.RemedyforceTicketEmail, "remedyforce_ticket_email", 2000);
        CheckLength(normalized.NocNotifyEmail, "noc_notify_email", 2000);
        CheckLength(normalized.NocOnpageEmail, "noc_onpage_email", 2000);
        CheckLength(normalized.ItnetworkOnpageEmail, "itnetwork_onpage_email", 2000);
        CheckLength(normalized.ElasticUrl, "elastic_url", 2048);
        CheckLength(normalized.CrimeAlertSms, "crime_alert_sms", 2000);
        CheckLength(normalized.CrimeAlertEmail, "crime_alert_email", 2000);
        CheckLength(normalized.SapStatusFeedUrl, "sap_status_feed_url", 2048);
        if (normalized.ElasticRequestTimeout is { } timeout && (!double.IsFinite(timeout) || timeout <= 0 || timeout > 120))
        {
            throw new ArgumentException("elastic_request_timeout must be greater than 0 and at most 120 seconds.");
        }
        if (normalized.ElasticMaxResults is < 1 or > 5000)
        {
            throw new ArgumentException("elastic_max_results must be an integer between 1 and 5000.");
        }

        await settings.SaveAsync(normalized, actorUserId, cancellationToken);
    }

    private static string? NormalizeRecipients(string? value, string field)
    {
        if (value is null)
        {
            return null;
        }
        if (string.IsNullOrWhiteSpace(value))
        {
            return "";
        }

        var candidates = value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries)
            .Select(candidate => candidate.Trim())
            .Where(candidate => candidate.Length > 0)
            .ToArray();
        if (candidates.Length > 100)
        {
            throw new ArgumentException("No more than 100 recipients may be configured per setting.");
        }

        var recipients = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var address in candidates)
        {
            if (!EmailAddressRules.IsValid(address))
            {
                throw new ArgumentException($"{field} must contain comma- or semicolon-separated email addresses.");
            }
            if (seen.Add(address))
            {
                recipients.Add(address);
            }
        }
        return string.Join(", ", recipients);
    }

    private static string? NormalizeElasticUrl(string? value)
    {
        if (value is null)
        {
            return null;
        }
        var url = value.Trim().TrimEnd('/');
        if (url.Length == 0)
        {
            return "";
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(parsed.Host)
            || parsed.UserInfo.Length > 0
            || parsed.Query.Length > 0
            || parsed.Fragment.Length > 0)
        {
            throw new ArgumentException("elastic_url must be an HTTP(S) URL without credentials, query, or fragment.");
        }
        return url;
    }

    // A tenant feed URL may carry its access token in the query, so only credentials and fragments are rejected.
    private static string? NormalizeFeedUrl(string? value)
    {
        if (value is null)
        {
            return null;
        }
        var url = value.Trim();
        if (url.Length == 0)
        {
            return "";
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(parsed.Host)
            || parsed.UserInfo.Length > 0
            || parsed.Fragment.Length > 0)
        {
            throw new ArgumentException("sap_status_feed_url must be an HTTP(S) RSS or Atom URL without credentials or fragment.");
        }
        return url;
    }

    private static string? TrimBounded(string? value, string field, int maximum)
    {
        if (value is null)
        {
            return null;
        }
        var trimmed = value.Trim();
        CheckLength(trimmed, field, maximum);
        return trimmed;
    }

    private static void CheckLength(string? value, string field, int maximum)
    {
        if (value is not null && value.Length > maximum)
        {
            throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        }
    }
}

public sealed class GisLinkSettingsCommands(
    IOperationalIntegrationSettingsStore settings,
    IGisLinkStatusStore linkStatuses)
{
    public const int MaximumLinksJsonLength = 1_000_000;
    public const int MaximumCredentialJsonLength = 8_192;

    private static readonly string[] AllowedFeatureEndpoints =
    [
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3",
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/0",
    ];

    public async Task<GisLinkSettingsView> GetAsync(CancellationToken cancellationToken)
    {
        var stored = await settings.GetGisLinkSettingsAsync(cancellationToken);
        var links = DeserializeLinks(stored.LinksJson);
        var statuses = linkStatuses.GetStatuses(links.Select(link => link.Id))
            .ToDictionary(status => status.LinkId, StringComparer.Ordinal);
        var entries = links.Select(link => new GisLinkSettingsEntry(
            link.Id,
            link.Name,
            link.EndpointUrl,
            link.SchemaJson,
            IsEnabled: true,
            statuses.GetValueOrDefault(link.Id) ?? NotVerified(link.Id))).ToArray();
        return new GisLinkSettingsView(entries, stored.SharedCredentialConfigured);
    }

    public Task<string?> GetCredentialJsonForProviderAsync(CancellationToken cancellationToken) =>
        settings.GetGisCredentialJsonAsync(cancellationToken);

    public async Task SaveAsync(
        GisLinkSettingsUpdate update,
        int actorUserId,
        string updatedBy,
        CancellationToken cancellationToken)
    {
        var links = ValidateLinks(update.Links);
        var linksJson = SerializeLinks(links);
        if (linksJson.Length > MaximumLinksJsonLength)
        {
            throw new ArgumentException($"gis_links_json must be no longer than {MaximumLinksJsonLength} characters.");
        }

        var credentialJson = update.CredentialProvided
            ? ValidateCredentialJson(update.SharedCredentialJson)
            : null;
        await settings.SaveGisLinkSettingsAsync(
            linksJson,
            credentialJson,
            update.CredentialProvided,
            updatedBy,
            actorUserId,
            cancellationToken);

        foreach (var link in links)
        {
            linkStatuses.Reset(link.Id);
        }
    }

    private static IReadOnlyList<GisLinkDefinition> ValidateLinks(IReadOnlyList<GisLinkDefinition> links)
    {
        if (links.Count > AllowedFeatureEndpoints.Length)
        {
            throw new ArgumentException("No more than two GIS feature links are allowed.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var endpoints = new HashSet<string>(StringComparer.Ordinal);
        var normalized = new List<GisLinkDefinition>(links.Count);
        foreach (var link in links)
        {
            var id = link.Id.Trim();
            var name = link.Name.Trim();
            var endpointUrl = link.EndpointUrl.Trim();
            if (id.Length == 0 || name.Length == 0)
            {
                throw new ArgumentException("Each GIS link requires an id and display name.");
            }
            if (!ids.Add(id))
            {
                throw new ArgumentException("GIS link ids must be unique.");
            }
            if (!AllowedFeatureEndpoints.Contains(endpointUrl, StringComparer.Ordinal))
            {
                throw new ArgumentException("GIS feature endpoint must exactly match an approved v1 HTTPS layer URL.");
            }
            if (!endpoints.Add(endpointUrl))
            {
                throw new ArgumentException("Each approved GIS feature endpoint may appear only once.");
            }

            var normalizedLink = link with { Id = id, Name = name, EndpointUrl = endpointUrl };
            ValidateSchema(normalizedLink);
            normalized.Add(normalizedLink);
        }
        return normalized;
    }

    private static void ValidateSchema(GisLinkDefinition link)
    {
        using var document = ParseJson(link.SchemaJson, "schemaJson");
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("sourceWkid", out var sourceWkid)
            || sourceWkid.ValueKind != JsonValueKind.Number
            || !sourceWkid.TryGetInt32(out var wkid)
            || wkid != 26915
            || !root.TryGetProperty("fields", out var fields)
            || fields.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("schemaJson must contain sourceWkid 26915 and a fields object.");
        }

        var roles = link.EndpointUrl.EndsWith("/3", StringComparison.Ordinal)
            ? new[] { "featureId", "displayName", "pointKind" }
            : new[] { "featureId", "spanId", "displayName", "measuredLengthM" };
        foreach (var role in roles)
        {
            if (!fields.TryGetProperty(role, out var sourceField)
                || sourceField.ValueKind != JsonValueKind.String
                || string.IsNullOrWhiteSpace(sourceField.GetString()))
            {
                throw new ArgumentException($"schemaJson.fields.{role} must name a source field.");
            }
        }

        if (link.EndpointUrl.EndsWith("/3", StringComparison.Ordinal))
        {
            if (!root.TryGetProperty("pointKindValues", out var pointKindValues)
                || pointKindValues.ValueKind != JsonValueKind.Object
                || !pointKindValues.EnumerateObject().Any())
            {
                throw new ArgumentException("schemaJson.pointKindValues must map owner-confirmed source subtype codes.");
            }
            foreach (var mapping in pointKindValues.EnumerateObject())
            {
                if (mapping.Value.ValueKind != JsonValueKind.String
                    || mapping.Value.GetString() is not ("SPLICE_POINT" or "HANDHOLE"))
                {
                    throw new ArgumentException("schemaJson.pointKindValues values must be SPLICE_POINT or HANDHOLE.");
                }
            }
        }
        else if (fields.GetProperty("measuredLengthM").GetString() != "meters")
        {
            throw new ArgumentException("The sdm_Cable measuredLengthM mapping must use the authoritative meters field.");
        }
    }

    private static string? ValidateCredentialJson(string? value)
    {
        if (value is null)
        {
            return null;
        }
        if (value.Length > MaximumCredentialJsonLength)
        {
            throw new ArgumentException($"gis_credential_json must be no longer than {MaximumCredentialJsonLength} characters.");
        }
        using var document = ParseJson(value, "sharedCredentialJson");
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("sharedCredentialJson must be a JSON object or null.");
        }
        return document.RootElement.GetRawText();
    }

    private static JsonDocument ParseJson(string value, string field)
    {
        try
        {
            return JsonDocument.Parse(value);
        }
        catch (JsonException)
        {
            throw new ArgumentException($"{field} must contain valid JSON.");
        }
    }

    private static string SerializeLinks(IReadOnlyList<GisLinkDefinition> links)
    {
        var stored = links.Select(link => new StoredGisLink(
            link.Id,
            link.Name,
            link.EndpointUrl,
            ParseJsonElement(link.SchemaJson))).ToArray();
        return JsonSerializer.Serialize(stored);
    }

    private static JsonElement ParseJsonElement(string value)
    {
        using var document = JsonDocument.Parse(value);
        return document.RootElement.Clone();
    }

    private static IReadOnlyList<GisLinkDefinition> DeserializeLinks(string? linksJson)
    {
        if (string.IsNullOrWhiteSpace(linksJson))
        {
            return [];
        }
        if (linksJson.Length > MaximumLinksJsonLength)
        {
            throw new InvalidOperationException("Stored GIS link configuration exceeds its size limit.");
        }

        var stored = JsonSerializer.Deserialize<List<StoredGisLink>>(linksJson)
            ?? throw new InvalidOperationException("Stored GIS link configuration is invalid.");
        return stored.Select(link => new GisLinkDefinition(
            link.Id,
            link.Name,
            link.EndpointUrl,
            link.Schema.GetRawText())).ToArray();
    }

    private static FiberNetworkLinkStatus NotVerified(string linkId) =>
        new(linkId, GisLinkStatus.NotVerified, null, null, null, null);

    private sealed record StoredGisLink(
        [property: JsonPropertyName("id")] string Id,
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("endpoint_url")] string EndpointUrl,
        [property: JsonPropertyName("schema")] JsonElement Schema);
}
