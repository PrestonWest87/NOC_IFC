using System.Text.Json;
using System.Text.Json.Serialization;

namespace NocIfc.Api.Contracts;

public sealed class ExecutiveWeatherBriefRequest
{
    [JsonPropertyName("analytics")]
    public JsonElement? Analytics { get; init; }

    [JsonPropertyName("p1_at_risk")]
    public int P1AtRisk { get; init; }

    [JsonPropertyName("forecast_date")]
    public string? ForecastDate { get; init; }

    [JsonPropertyName("forecast_data")]
    public JsonElement? ForecastData { get; init; }
}


public sealed class ForecastDayBriefRequest
{
    [JsonPropertyName("date")]
    public string? Date { get; init; }

    [JsonPropertyName("forecast_data")]
    public JsonElement? ForecastData { get; init; }
}
