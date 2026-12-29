using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using NocIfc.Application.Abstractions.Regional;
using NocIfc.Domain.Settings;

namespace NocIfc.Application.Features.Regional;

public sealed class RegionalForecastQueries(INwsForecastProvider forecasts)
{
    private const int MaxRegionalForecastPeriods = 14;
    private const int MaxConcurrentRegionalLookups = 6;
    private static readonly SemaphoreSlim RegionalForecastConcurrency = new(MaxConcurrentRegionalLookups);

    public async Task<JsonNode?> GetAsync(double latitude, double longitude, CancellationToken cancellationToken)
    {
        ValidateCoordinates(latitude, longitude);
        var periods = await GetForecastPeriodsJsonAsync(latitude, longitude, cancellationToken);
        return periods is null ? null : JsonNode.Parse(periods);
    }

    public async Task<JsonObject> GetOutlookAsync(
        IReadOnlyList<MonitoredLocationEntry> locations,
        CancellationToken cancellationToken)
    {
        var coordinates = locations
            .Where(HasValidCoordinates)
            .Select(location => new Coordinate(location.Latitude!.Value, location.Longitude!.Value))
            .Distinct()
            .ToArray();

        var fetched = await Task.WhenAll(coordinates.Select(async coordinate =>
        {
            try
            {
                return (Coordinate: coordinate, Periods: await GetForecastPeriodsArrayAsync(
                    coordinate.Latitude, coordinate.Longitude, cancellationToken));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return (Coordinate: coordinate, Periods: null);
            }
        }));
        var periodsByCoordinate = fetched.ToDictionary(item => item.Coordinate, item => item.Periods);

        var siteForecasts = new JsonArray();
        var forecastedSites = 0;
        var missingCoordinateSites = 0;
        var invalidCoordinateSites = 0;
        var unavailableSites = 0;
        var periodCount = 0;

        foreach (var location in locations)
        {
            var hasCoordinates = location.Latitude.HasValue && location.Longitude.HasValue;
            var validCoordinates = HasValidCoordinates(location);
            JsonArray? periods = null;
            var status = "missing_coordinates";

            if (!hasCoordinates)
            {
                missingCoordinateSites++;
            }
            else if (!validCoordinates)
            {
                invalidCoordinateSites++;
                status = "invalid_coordinates";
            }
            else
            {
                periodsByCoordinate.TryGetValue(
                    new Coordinate(location.Latitude!.Value, location.Longitude!.Value), out periods);
                if (periods is { Count: > 0 })
                {
                    forecastedSites++;
                    periodCount += periods.Count;
                    status = "ok";
                }
                else
                {
                    unavailableSites++;
                    status = "unavailable";
                }
            }

            siteForecasts.Add(new JsonObject
            {
                ["site_id"] = location.Id,
                ["site"] = location.Name,
                ["site_type"] = location.LocationType,
                ["district"] = location.District,
                ["priority"] = location.Priority,
                ["latitude"] = location.Latitude is { } latitude ? JsonValue.Create(latitude) : null,
                ["longitude"] = location.Longitude is { } longitude ? JsonValue.Create(longitude) : null,
                ["status"] = status,
                ["forecast_periods"] = periods?.DeepClone() ?? new JsonArray(),
            });
        }

        var overallStatus = locations.Count == 0
            ? "no_locations"
            : forecastedSites == locations.Count
                ? "ok"
                : forecastedSites == 0 && unavailableSites == 0
                    ? "no_coordinates"
                    : forecastedSites == 0
                        ? "unavailable"
                        : "partial";

        return new JsonObject
        {
            ["source"] = "National Weather Service",
            ["source_url"] = "https://api.weather.gov",
            ["generated_at_utc"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["horizon_days"] = 7,
            ["status"] = overallStatus,
            ["site_count"] = locations.Count,
            ["forecasted_site_count"] = forecastedSites,
            ["missing_coordinate_site_count"] = missingCoordinateSites,
            ["invalid_coordinate_site_count"] = invalidCoordinateSites,
            ["unavailable_site_count"] = unavailableSites,
            ["unique_coordinate_count"] = coordinates.Length,
            ["period_count"] = periodCount,
            ["forecasts"] = siteForecasts,
        };
    }

    private async Task<string?> GetForecastPeriodsJsonAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        await RegionalForecastConcurrency.WaitAsync(cancellationToken);
        try
        {
            return await forecasts.GetForecastPeriodsJsonAsync(latitude, longitude, cancellationToken);
        }
        finally
        {
            RegionalForecastConcurrency.Release();
        }
    }

    private async Task<JsonArray?> GetForecastPeriodsArrayAsync(
        double latitude,
        double longitude,
        CancellationToken cancellationToken)
    {
        var json = await GetForecastPeriodsJsonAsync(latitude, longitude, cancellationToken);
        if (json is null)
        {
            return null;
        }

        try
        {
            if (JsonNode.Parse(json) is not JsonArray source)
            {
                return null;
            }

            var periods = new JsonArray();
            foreach (var period in source.OfType<JsonObject>().Take(MaxRegionalForecastPeriods))
            {
                periods.Add(ToForecastPeriod(period));
            }
            return periods.Count == 0 ? null : periods;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static JsonObject ToForecastPeriod(JsonObject source) => new()
    {
        ["number"] = Clone(source["number"]),
        ["name"] = TextNode(source["name"], 80),
        ["start_time"] = TextNode(source["startTime"], 64),
        ["end_time"] = TextNode(source["endTime"], 64),
        ["is_daytime"] = Clone(source["isDaytime"]),
        ["temperature"] = Clone(source["temperature"]),
        ["temperature_unit"] = TextNode(source["temperatureUnit"], 16),
        ["probability_of_precipitation"] = Clone(source["probabilityOfPrecipitation"]?["value"]),
        ["wind_speed"] = TextNode(source["windSpeed"], 64),
        ["wind_direction"] = TextNode(source["windDirection"], 16),
        ["short_forecast"] = TextNode(source["shortForecast"], 256),
        ["detailed_forecast"] = TextNode(source["detailedForecast"], 1_200),
    };

    private static JsonNode? Clone(JsonNode? value) => value?.DeepClone();

    private static JsonNode? TextNode(JsonNode? value, int maxLength)
    {
        if (value is not JsonValue jsonValue
            || !jsonValue.TryGetValue<string>(out var text)
            || string.IsNullOrWhiteSpace(text))
        {
            return null;
        }
        return JsonValue.Create(text.Length <= maxLength ? text : text[..maxLength]);
    }

    private static bool HasValidCoordinates(MonitoredLocationEntry location) =>
        location.Latitude is { } latitude
        && double.IsFinite(latitude) && latitude is >= -90 and <= 90
        && location.Longitude is { } longitude
        && double.IsFinite(longitude) && longitude is >= -180 and <= 180;

    private static void ValidateCoordinates(double latitude, double longitude)
    {
        if (!double.IsFinite(latitude) || latitude is < -90 or > 90)
        {
            throw new ArgumentOutOfRangeException(nameof(latitude), "lat must be between -90 and 90.");
        }
        if (!double.IsFinite(longitude) || longitude is < -180 or > 180)
        {
            throw new ArgumentOutOfRangeException(nameof(longitude), "lon must be between -180 and 180.");
        }
    }

    private readonly record struct Coordinate(double Latitude, double Longitude);
}
