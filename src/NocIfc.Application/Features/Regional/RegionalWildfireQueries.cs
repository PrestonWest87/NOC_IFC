using System.Globalization;
using System.Text.Json.Nodes;
using NocIfc.Application.Abstractions.Regional;

namespace NocIfc.Application.Features.Regional;

public sealed class RegionalWildfireQueries(IRegionalWildfireProvider wildfires)
{
    public async Task<JsonNode?> GetAsync(string? bbox, CancellationToken cancellationToken)
    {
        var viewport = RegionalDataQueries.ParseBoundingBox(bbox);
        var payload = JsonNode.Parse(await wildfires.GetActiveWildfiresJsonAsync(cancellationToken));
        if (payload is not JsonObject data)
        {
            return payload;
        }
        RemoveSmallFires(data);
        if (viewport is null)
        {
            return data;
        }

        if (data["incidents"] is JsonArray incidents)
        {
            var visible = new JsonArray();
            foreach (var incident in incidents)
            {
                if (incident is not JsonObject fire
                    || !TryNumber(fire["lon"], out var longitude)
                    || !TryNumber(fire["lat"], out var latitude))
                {
                    continue;
                }
                if (longitude >= viewport.Value.West && longitude <= viewport.Value.East
                    && latitude >= viewport.Value.South && latitude <= viewport.Value.North)
                {
                    visible.Add(incident.DeepClone());
                }
            }
            data["incidents"] = visible;
        }

        FilterGeometryList(data, "perimeters", viewport.Value);
        FilterGeometryList(data, "footprints", viewport.Value);
        return data;
    }

    /// <summary>Hide fires of one acre or less from display; proximity alerting reads the provider directly.</summary>
    private static void RemoveSmallFires(JsonObject data)
    {
        if (data["incidents"] is not JsonArray incidents)
        {
            return;
        }
        var smallIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var kept = new JsonArray();
        foreach (var incident in incidents)
        {
            if (incident is JsonObject fire && IsSmallFire(fire))
            {
                if (fire["irwin_id"]?.ToString() is { Length: > 0 } id) smallIds.Add(id);
                continue;
            }
            kept.Add(incident?.DeepClone());
        }
        data["incidents"] = kept;
        foreach (var key in new[] { "perimeters", "footprints" })
        {
            if (data[key] is not JsonArray features) continue;
            var visible = new JsonArray();
            foreach (var feature in features)
            {
                if (feature is JsonObject item && (IsSmallFire(item)
                    || item["irwin_id"]?.ToString() is { Length: > 0 } id && smallIds.Contains(id)))
                {
                    continue;
                }
                visible.Add(feature?.DeepClone());
            }
            data[key] = visible;
        }
    }

    private static bool IsSmallFire(JsonObject fire) =>
        TryNumber(fire["acres"], out var acres) && acres <= 1.0;

    private static void FilterGeometryList(JsonObject data, string key, Wgs84Box viewport)
    {
        if (data[key] is not JsonArray features)
        {
            return;
        }
        var visible = new JsonArray();
        foreach (var feature in features)
        {
            if (feature is not JsonObject item
                || RegionalGeoJsonViewportFilter.IntersectsViewport(item["geometry"], viewport))
            {
                visible.Add(feature?.DeepClone());
            }
        }
        data[key] = visible;
    }

    private static bool TryNumber(JsonNode? value, out double number)
    {
        if (value is JsonValue jsonValue && jsonValue.TryGetValue<double>(out number) && double.IsFinite(number))
        {
            return true;
        }
        if (value is JsonValue stringValue && stringValue.TryGetValue<string>(out var text)
            && double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out number)
            && double.IsFinite(number))
        {
            return true;
        }
        number = 0;
        return false;
    }
}
