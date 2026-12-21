using System.Text.Json;
using System.Text.Json.Serialization;

namespace NocIfc.Api.Contracts;

public sealed class HazardWeatherBriefRequest
{
    [JsonPropertyName("analytics")]
    public JsonElement? Analytics { get; init; }

    [JsonPropertyName("affected_sites")]
    public JsonElement? AffectedSites { get; init; }

    [JsonPropertyName("total_intersections")]
    public int TotalIntersections { get; init; }

    [JsonPropertyName("forecast_date")]
    public string? ForecastDate { get; init; }

    [JsonPropertyName("forecast_data")]
    public JsonElement? ForecastData { get; init; }

    [JsonPropertyName("forecast_status")]
    public string? ForecastStatus { get; init; }

    [JsonPropertyName("forecast_generated_at_utc")]
    public string? ForecastGeneratedAtUtc { get; init; }

    [JsonPropertyName("forecast_sites")]
    public JsonElement? ForecastSites { get; init; }

    [JsonPropertyName("total_forecast_sites")]
    public int TotalForecastSites { get; init; }
}
