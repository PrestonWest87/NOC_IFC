using System.Text.Json;
using System.Text.Json.Serialization;

namespace NocIfc.Api.Contracts;

public sealed class RegionalSitrepEmailRequest
{
    [JsonPropertyName("to")]
    public string? To { get; init; }

    [JsonPropertyName("analytics")]
    public JsonElement? Analytics { get; init; }

    [JsonPropertyName("p1_at_risk")]
    public int P1AtRisk { get; init; }

    [JsonPropertyName("briefing")]
    public string? Briefing { get; init; }

    [JsonPropertyName("analyst_notes")]
    public string? AnalystNotes { get; init; }
}


public sealed class ForecastSitrepEmailRequest
{
    [JsonPropertyName("to")]
    public string? To { get; init; }

    [JsonPropertyName("date")]
    public string? Date { get; init; }

    [JsonPropertyName("forecast_data")]
    public JsonElement? ForecastData { get; init; }

    [JsonPropertyName("briefing")]
    public string? Briefing { get; init; }

    [JsonPropertyName("analyst_notes")]
    public string? AnalystNotes { get; init; }
}

public sealed class HazardSitrepEmailRequest
{
    [JsonPropertyName("to")]
    public string? To { get; init; }

    [JsonPropertyName("site_type_scope")]
    public IReadOnlyList<string>? SiteTypeScope { get; init; } = [];

    [JsonPropertyName("sites")]
    public IReadOnlyList<HazardSitrepSiteRequest?>? Sites { get; init; } = [];
}

public sealed class HazardSitrepSiteRequest
{
    [JsonPropertyName("site")]
    public string? Site { get; init; }

    [JsonPropertyName("site_type")]
    public string? SiteType { get; init; }

    [JsonPropertyName("district")]
    public string? District { get; init; }

    [JsonPropertyName("priority")]
    public string? Priority { get; init; }

    [JsonPropertyName("hazard")]
    public string? Hazard { get; init; }

    [JsonPropertyName("severity")]
    public string? Severity { get; init; }
}

public sealed class BriefBroadcastRequest
{
    [JsonPropertyName("email")]
    public string? Email { get; init; } = "";
}
