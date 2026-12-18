using System.Text.Json;
using System.Text.Json.Serialization;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Contracts;

public sealed class IntegrationSettingsUpdateRequest
{
    [JsonExtensionData]
    public Dictionary<string, JsonElement> Values { get; init; } = new(StringComparer.Ordinal);

    public OperationalIntegrationSettingsUpdate ToUpdate()
    {
        var allowed = new HashSet<string>(
            [
                "risk_alert_recipients", "remedyforce_ticket_email", "noc_notify_email",
                "noc_onpage_email", "itnetwork_onpage_email", "elastic_url", "elastic_api_key",
                "elastic_verify_certs", "elastic_ca_certs", "elastic_request_timeout",
                "elastic_max_results", "crime_alert_sms", "crime_alert_email", "sap_status_feed_url",
            ],
            StringComparer.Ordinal);
        var unknown = Values.Keys.FirstOrDefault(key => !allowed.Contains(key));
        if (unknown is not null)
        {
            throw new ArgumentException($"Unsupported integration setting: {unknown}");
        }

        return new OperationalIntegrationSettingsUpdate(
            ReadString("risk_alert_recipients"),
            ReadString("remedyforce_ticket_email"),
            ReadString("noc_notify_email"),
            ReadString("noc_onpage_email"),
            ReadString("itnetwork_onpage_email"),
            ReadString("elastic_url"),
            ReadString("elastic_api_key"),
            ReadBool("elastic_verify_certs"),
            ReadString("elastic_ca_certs"),
            ReadDouble("elastic_request_timeout"),
            ReadInt("elastic_max_results"),
            ReadString("crime_alert_sms"),
            ReadString("crime_alert_email"),
            ReadString("sap_status_feed_url"),
            Values.Keys.ToHashSet(StringComparer.Ordinal));
    }

    private string? ReadString(string key)
    {
        if (!Values.TryGetValue(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"{key} must be text or null.");
        }
        return value.GetString();
    }

    private bool? ReadBool(string key)
    {
        if (!Values.TryGetValue(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ArgumentException($"{key} must be a boolean or null.");
        }
        return value.GetBoolean();
    }

    private double? ReadDouble(string key)
    {
        if (!Values.TryGetValue(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var number))
        {
            throw new ArgumentException($"{key} must be a number or null.");
        }
        return number;
    }

    private int? ReadInt(string key)
    {
        if (!Values.TryGetValue(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var number))
        {
            throw new ArgumentException($"{key} must be an integer or null.");
        }
        return number;
    }
}

public sealed record IntegrationSettingsResponse(
    [property: JsonPropertyName("risk_alert_recipients")] string RiskAlertRecipients,
    [property: JsonPropertyName("remedyforce_ticket_email")] string RemedyforceTicketEmail,
    [property: JsonPropertyName("noc_notify_email")] string NocNotifyEmail,
    [property: JsonPropertyName("noc_onpage_email")] string NocOnpageEmail,
    [property: JsonPropertyName("itnetwork_onpage_email")] string ItnetworkOnpageEmail,
    [property: JsonPropertyName("elastic_url")] string ElasticUrl,
    [property: JsonPropertyName("elastic_api_key_configured")] bool ElasticApiKeyConfigured,
    [property: JsonPropertyName("elastic_verify_certs")] bool ElasticVerifyCerts,
    [property: JsonPropertyName("elastic_ca_certs")] string ElasticCaCerts,
    [property: JsonPropertyName("elastic_request_timeout")] double ElasticRequestTimeout,
    [property: JsonPropertyName("elastic_max_results")] int ElasticMaxResults,
    [property: JsonPropertyName("crime_alert_sms")] string CrimeAlertSms,
    [property: JsonPropertyName("crime_alert_email")] string CrimeAlertEmail,
    [property: JsonPropertyName("sap_status_feed_url")] string SapStatusFeedUrl,
    [property: JsonPropertyName("sources")] IReadOnlyDictionary<string, string> Sources)
{
    public static IntegrationSettingsResponse From(OperationalIntegrationSettings settings) => new(
        settings.RiskAlertRecipients,
        settings.RemedyforceTicketEmail,
        settings.NocNotifyEmail,
        settings.NocOnpageEmail,
        settings.ItnetworkOnpageEmail,
        settings.ElasticUrl,
        settings.ElasticApiKeyConfigured,
        settings.ElasticVerifyCerts,
        settings.ElasticCaCerts,
        settings.ElasticRequestTimeout,
        settings.ElasticMaxResults,
        settings.CrimeAlertSms,
        settings.CrimeAlertEmail,
        settings.SapStatusFeedUrl,
        settings.Sources);
}

public sealed class GisLinksUpdateRequest
{
    public List<GisLinkDefinitionRequest>? Links { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement> Extra { get; init; } = new(StringComparer.Ordinal);

    public GisLinkSettingsUpdate ToUpdate()
    {
        var unknown = Extra.Keys.Where(key => key != "sharedCredentialJson").Order(StringComparer.Ordinal).FirstOrDefault();
        if (unknown is not null)
        {
            throw new ArgumentException($"Unsupported GIS link setting: {unknown}");
        }
        if (Links is null)
        {
            throw new ArgumentException("links must be an array.");
        }

        var credentialProvided = Extra.TryGetValue("sharedCredentialJson", out var credentialValue);
        string? credentialJson = null;
        if (credentialProvided && credentialValue.ValueKind != JsonValueKind.Null)
        {
            if (credentialValue.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException("sharedCredentialJson must be an object or null.");
            }
            credentialJson = credentialValue.GetRawText();
        }

        return new GisLinkSettingsUpdate(
            Links.Select(link => link.ToDefinition()).ToArray(),
            credentialJson,
            credentialProvided);
    }
}

public sealed class GisLinkDefinitionRequest
{
    public string? Id { get; init; }
    public string? Name { get; init; }
    public string? EndpointUrl { get; init; }
    public JsonElement SchemaJson { get; init; }

    public GisLinkDefinition ToDefinition() => new(
        Id ?? "",
        Name ?? "",
        EndpointUrl ?? "",
        SchemaJson.ValueKind == JsonValueKind.Undefined ? "" : SchemaJson.GetRawText());
}

public sealed record GisLinkSettingsEntryResponse(
    string Id,
    string Name,
    string EndpointUrl,
    JsonElement SchemaJson,
    bool IsEnabled,
    string Status);

public sealed record GisLinkSettingsResponse(
    IReadOnlyList<GisLinkSettingsEntryResponse> Links,
    bool SharedCredentialConfigured)
{
    public static GisLinkSettingsResponse From(GisLinkSettingsView settings) => new(
        settings.Links.Select(link => new GisLinkSettingsEntryResponse(
            link.Id,
            link.Name,
            link.EndpointUrl,
            ParseSchema(link.SchemaJson),
            link.IsEnabled,
            StatusCode(link.Status.Status))).ToArray(),
        settings.SharedCredentialConfigured);

    private static JsonElement ParseSchema(string schemaJson)
    {
        using var document = JsonDocument.Parse(schemaJson);
        return document.RootElement.Clone();
    }

    private static string StatusCode(GisLinkStatus status) => status switch
    {
        GisLinkStatus.NotVerified => "NOT_VERIFIED",
        GisLinkStatus.Available => "AVAILABLE",
        GisLinkStatus.Unavailable => "UNAVAILABLE",
        GisLinkStatus.AuthenticationFailed => "AUTHENTICATION_FAILED",
        GisLinkStatus.InvalidConfiguration => "INVALID_CONFIGURATION",
        GisLinkStatus.UnsupportedQuery => "UNSUPPORTED_QUERY",
        GisLinkStatus.OverLimit => "OVER_LIMIT",
        _ => "NOT_VERIFIED",
    };
}

public sealed class FiberNetworkDatabaseConnectionRequest
{
    public string? ServerName { get; init; }
    public string? IpAddress { get; init; }
    public string? InstanceName { get; init; }
    public int? TcpPort { get; init; }
    public string? DatabaseName { get; init; }
    public string? Username { get; init; }
    public bool? RequireTls { get; init; }
    public string? Password { get; init; }
    public bool ClearPassword { get; init; }

    public FiberNetworkDatabaseConnectionUpdate ToUpdate() => new(
        new SqlServerConnectionInfo(
            ServerName ?? "",
            IpAddress ?? "",
            InstanceName ?? "",
            TcpPort,
            DatabaseName,
            Username ?? "",
            RequireTls),
        Password,
        ClearPassword);
}

public sealed class FiberNetworkTableDefinitionRequest
{
    public string? Id { get; init; }
    public string? Name { get; init; }
    public string? SchemaName { get; init; }
    public string? TableName { get; init; }
    public string? LayerType { get; init; }
    public JsonElement SchemaJson { get; init; }

    public FiberNetworkTableDefinition ToDefinition() => new(
        Id ?? "",
        Name ?? "",
        SchemaName ?? "",
        TableName ?? "",
        LayerType ?? "",
        SchemaJson.ValueKind == JsonValueKind.Undefined ? "" : SchemaJson.GetRawText());
}

public sealed class FiberNetworkTablesUpdateRequest
{
    public List<FiberNetworkTableDefinitionRequest>? Tables { get; init; }
}

public sealed class FiberNetworkTableNameRequest
{
    public string? SchemaName { get; init; }
    public string? TableName { get; init; }
}

public sealed record FiberNetworkDatabaseConnectionResponse(
    string ServerName,
    string IpAddress,
    string InstanceName,
    int? TcpPort,
    string? DatabaseName,
    string Username,
    bool RequireTls);

public sealed record FiberNetworkTableDefinitionResponse(
    string Id,
    string Name,
    string SchemaName,
    string TableName,
    string LayerType,
    JsonElement SchemaJson);

public sealed record FiberNetworkDatabaseSettingsResponse(
    FiberNetworkDatabaseConnectionResponse? Connection,
    IReadOnlyList<FiberNetworkTableDefinitionResponse> Tables,
    bool PasswordConfigured)
{
    public static FiberNetworkDatabaseSettingsResponse From(FiberNetworkDatabaseSettingsView settings) => new(
        settings.Connection is null
            ? null
            : new FiberNetworkDatabaseConnectionResponse(
                settings.Connection.ServerName,
                settings.Connection.IpAddress,
                settings.Connection.InstanceName,
                settings.Connection.TcpPort,
                settings.Connection.DatabaseName,
                settings.Connection.Username,
                settings.Connection.RequireTls ?? true),
        settings.Tables.Select(table => new FiberNetworkTableDefinitionResponse(
            table.Id,
            table.Name,
            table.SchemaName,
            table.TableName,
            table.LayerType,
            ParseSchema(table.SchemaJson))).ToArray(),
        settings.PasswordConfigured);

    private static JsonElement ParseSchema(string value)
    {
        using var document = JsonDocument.Parse(value);
        return document.RootElement.Clone();
    }
}

public sealed record SqlServerConnectionTestResponse(string Status, int? ProviderErrorNumber)
{
    public static SqlServerConnectionTestResponse From(SqlServerConnectionTestResult result) =>
        new(StatusCode(result.Status), result.ProviderErrorNumber);

    internal static string StatusCode(SqlServerMetadataStatus status) => status switch
    {
        SqlServerMetadataStatus.Available => "AVAILABLE",
        SqlServerMetadataStatus.CredentialsNotConfigured => "CREDENTIALS_NOT_CONFIGURED",
        SqlServerMetadataStatus.InvalidConfiguration => "INVALID_CONFIGURATION",
        SqlServerMetadataStatus.AuthenticationFailed => "AUTHENTICATION_FAILED",
        SqlServerMetadataStatus.CertificateValidationFailed => "TLS_CERTIFICATE_FAILED",
        SqlServerMetadataStatus.ConnectionTimedOut => "CONNECTION_TIMED_OUT",
        SqlServerMetadataStatus.ServerUnreachable => "SERVER_UNREACHABLE",
        SqlServerMetadataStatus.TableNotFoundOrNotVisible => "TABLE_NOT_FOUND_OR_NOT_VISIBLE",
        SqlServerMetadataStatus.OverLimit => "OVER_LIMIT",
        SqlServerMetadataStatus.GatewayUnavailable => "GATEWAY_UNAVAILABLE",
        _ => "UNAVAILABLE",
    };
}

public sealed record SqlServerColumnMetadataResponse(
    string Name,
    string DataType,
    bool Nullable,
    int OrdinalPosition,
    int? CharacterMaximumLength,
    int? NumericPrecision,
    int? NumericScale);

public sealed record SqlServerColumnDiscoveryResponse(
    string Status,
    IReadOnlyList<SqlServerColumnMetadataResponse> Columns,
    int? ProviderErrorNumber)
{
    public static SqlServerColumnDiscoveryResponse From(SqlServerColumnDiscoveryResult result) => new(
        SqlServerConnectionTestResponse.StatusCode(result.Status),
        result.Columns.Select(column => new SqlServerColumnMetadataResponse(
            column.Name,
            column.DataType,
            column.Nullable,
            column.OrdinalPosition,
            column.CharacterMaximumLength,
            column.NumericPrecision,
            column.NumericScale)).ToArray(),
        result.ProviderErrorNumber);
}


public sealed record SqlServerTopologyDiagnosticExampleResponse(
    string CableId,
    string? SpanNumber,
    string? SectionId,
    string Endpoint,
    string? PointId,
    string? PointName,
    string? PointKindCode);

public sealed record SqlServerTopologyDiagnosticResponse(
    string Status,
    int CableRowsChecked,
    int StartEndpointsMatched,
    int StartEndpointsUnmatched,
    int EndEndpointsMatched,
    int EndEndpointsUnmatched,
    int AmbiguousEndpoints,
    bool Truncated,
    IReadOnlyList<SqlServerTopologyDiagnosticExampleResponse> Examples,
    int? ProviderErrorNumber,
    string? Message)
{
    public static SqlServerTopologyDiagnosticResponse From(SqlServerTopologyDiagnosticResult result) => new(
        result.Status switch
        {
            SqlServerTopologyDiagnosticStatus.Available => "AVAILABLE",
            SqlServerTopologyDiagnosticStatus.CredentialsNotConfigured => "CREDENTIALS_NOT_CONFIGURED",
            SqlServerTopologyDiagnosticStatus.InvalidConfiguration => "INVALID_CONFIGURATION",
            SqlServerTopologyDiagnosticStatus.AuthenticationFailed => "AUTHENTICATION_FAILED",
            _ => "UNAVAILABLE",
        },
        result.CableRowsChecked,
        result.StartEndpointsMatched,
        result.StartEndpointsUnmatched,
        result.EndEndpointsMatched,
        result.EndEndpointsUnmatched,
        result.AmbiguousEndpoints,
        result.Truncated,
        result.Examples.Select(example => new SqlServerTopologyDiagnosticExampleResponse(
            example.CableId,
            example.SpanNumber,
            example.SectionId,
            example.Endpoint,
            example.PointId,
            example.PointName,
            example.PointKindCode)).ToArray(),
        result.ProviderErrorNumber,
        result.Message);
}
