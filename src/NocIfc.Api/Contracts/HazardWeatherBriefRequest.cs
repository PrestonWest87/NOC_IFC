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
}
