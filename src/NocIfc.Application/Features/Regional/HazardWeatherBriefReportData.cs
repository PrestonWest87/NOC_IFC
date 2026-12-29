using System.Globalization;
using System.Text.Json;

namespace NocIfc.Application.Features.Regional;

public sealed record HazardWeatherBriefSite(
    string Site,
    string Priority,
    string District,
    string SiteType,
    string Hazard,
    string Severity,
    string Effective,
    string Expires);

public sealed record HazardWeatherBriefForecastSite(
    int SiteId,
    string Site,
    string Priority,
    string District,
    string SiteType,
    string Status,
    string ExpectedConditions);

public sealed record HazardWeatherBriefHazardCount(string Hazard, int Intersections);

public sealed record HazardWeatherBriefSiteTypeBreakdown(
    string SiteType,
    int TotalSites,
    int AtRiskSites,
    int TotalIntersections,
    int PriorityOneSites,
    int PriorityTwoSites,
    IReadOnlyList<HazardWeatherBriefHazardCount> TopHazards);

public sealed record HazardWeatherBriefForecastReport(
    DateOnly Date,
    string Status,
    string GeneratedAtUtc,
    ForecastDayReportData Metrics,
    int TotalSites,
    int IncludedSites,
    bool IsTruncated,
    IReadOnlyList<HazardWeatherBriefForecastSite> Sites);

public sealed record HazardWeatherBriefReportData(
    int TotalSites,
    int AtRiskSites,
    string HighestRisk,
    IReadOnlyList<string> SelectedSiteTypes,
    IReadOnlyList<HazardWeatherBriefSiteTypeBreakdown> SiteTypeBreakdowns,
    bool SiteTypeBreakdownsTruncated,
    int TotalIntersections,
    int IncludedAffectedSites,
    int IncludedPriorityOneSites,
    int IncludedCriticalInfrastructureSites,
    bool IsTruncated,
    IReadOnlyList<HazardWeatherBriefSite> Intersections,
    HazardWeatherBriefForecastReport? Forecast)
{
    private const int MaxSites = 100_000;
    private const int MaxIntersections = 100;
    private const int MaxAnalyticsCharacters = 20_000;
    private const int MaxIntersectionCharacters = 50_000;
    private const int MaxForecastSites = 50;
    private const int MaxForecastSiteCharacters = 50_000;
    private const int MaxSiteTypeBreakdowns = 20;
    private const int MaxHazardsPerSiteType = 3;

    public static HazardWeatherBriefReportData Parse(
        JsonElement? analytics,
        JsonElement? affectedSites,
        int totalIntersections,
        string? forecastDate = null,
        JsonElement? forecastData = null,
        string? forecastStatus = null,
        string? forecastGeneratedAtUtc = null,
        JsonElement? forecastSites = null,
        int totalForecastSites = 0)
    {
        var analyticsRoot = analytics ?? default;
        if (analyticsRoot.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.Object)
            || analytics is { } rawAnalytics && rawAnalytics.GetRawText().Length > MaxAnalyticsCharacters)
        {
            throw new ArgumentException($"analytics must be a JSON object of at most {MaxAnalyticsCharacters:N0} characters.");
        }

        if (totalIntersections is < 0 or > MaxSites)
        {
            throw new ArgumentOutOfRangeException(nameof(totalIntersections), $"total_intersections must be between 0 and {MaxSites}.");
        }

        if (affectedSites is null
            || affectedSites.Value.ValueKind != JsonValueKind.Array
            || affectedSites.Value.GetRawText().Length > MaxIntersectionCharacters
            || affectedSites.Value.GetArrayLength() > MaxIntersections)
        {
            throw new ArgumentException(
                $"affected_sites must be an array of at most {MaxIntersections} intersections and {MaxIntersectionCharacters:N0} characters.");
        }

        var sourceRows = affectedSites.Value;
        if (sourceRows.GetArrayLength() > totalIntersections)
        {
            throw new ArgumentException("total_intersections cannot be less than the supplied affected_sites count.");
        }
        if (totalIntersections > 0 && sourceRows.GetArrayLength() == 0)
        {
            throw new ArgumentException("affected_sites must include records when total_intersections is greater than zero.");
        }

        var totalSites = ReadCount(analyticsRoot, "total_sites");
        var atRiskSites = ReadCount(analyticsRoot, "at_risk_sites");
        if (atRiskSites > totalSites)
        {
            throw new ArgumentException("analytics.at_risk_sites cannot exceed analytics.total_sites.");
        }
        var selectedSiteTypes = ReadStringArray(
            analyticsRoot, "selected_site_types", MaxSiteTypeBreakdowns, 120, "analytics.selected_site_types");
        if (selectedSiteTypes.Distinct(StringComparer.OrdinalIgnoreCase).Count() != selectedSiteTypes.Count)
        {
            throw new ArgumentException("analytics.selected_site_types cannot contain duplicate types.");
        }
        var siteTypeBreakdowns = ReadSiteTypeBreakdowns(analyticsRoot);
        var siteTypeBreakdownsTruncated = ReadOptionalBoolean(analyticsRoot, "site_type_breakdowns_truncated");
        if (siteTypeBreakdowns.Count > 0)
        {
            if (siteTypeBreakdowns.Select(item => item.SiteType).Distinct(StringComparer.OrdinalIgnoreCase).Count()
                != siteTypeBreakdowns.Count)
            {
                throw new ArgumentException("analytics.site_type_breakdowns cannot contain duplicate site types.");
            }
            if (siteTypeBreakdowns.Any(item => item.TotalSites > totalSites
                || item.AtRiskSites > atRiskSites
                || item.TotalIntersections > totalIntersections))
            {
                throw new ArgumentException("analytics.site_type_breakdowns counts cannot exceed the overall scope.");
            }
            if (selectedSiteTypes.Count > 0
                && siteTypeBreakdowns.Any(item => !selectedSiteTypes.Contains(item.SiteType, StringComparer.OrdinalIgnoreCase)))
            {
                throw new ArgumentException("analytics.site_type_breakdowns must remain within analytics.selected_site_types.");
            }
            if (!siteTypeBreakdownsTruncated
                && (siteTypeBreakdowns.Sum(item => item.TotalSites) > totalSites
                    || siteTypeBreakdowns.Sum(item => item.AtRiskSites) > atRiskSites
                    || siteTypeBreakdowns.Sum(item => item.TotalIntersections) > totalIntersections))
            {
                throw new ArgumentException("analytics.site_type_breakdowns totals cannot exceed the overall scope.");
            }
        }

        var intersections = sourceRows.EnumerateArray()
            .Select((row, index) => ReadIntersection(row, index))
            .OrderBy(row => PriorityTier(row.Priority))
            .ThenByDescending(IsCriticalInfrastructure)
            .ThenByDescending(SeverityRank)
            .ThenBy(row => row.Site, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Hazard, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var affectedSiteCount = intersections.Select(SiteIdentity).Distinct(StringComparer.Ordinal).Count();
        if (affectedSiteCount > totalSites)
        {
            throw new ArgumentException("The supplied affected_sites cannot contain more unique sites than analytics.total_sites.");
        }
        var forecast = ParseForecast(
            forecastDate, forecastData, forecastStatus, forecastGeneratedAtUtc, forecastSites, totalForecastSites);

        return new HazardWeatherBriefReportData(
            totalSites,
            atRiskSites,
            ReadLabel(analyticsRoot, "highest_risk", "None"),
            selectedSiteTypes,
            siteTypeBreakdowns,
            siteTypeBreakdownsTruncated,
            totalIntersections,
            affectedSiteCount,
            intersections.Where(row => PriorityTier(row.Priority) == 1)
                .Select(row => row.Site).Distinct(StringComparer.Ordinal).Count(),
            intersections.Where(IsCriticalInfrastructure)
                .Select(row => row.Site).Distinct(StringComparer.Ordinal).Count(),
            totalIntersections > intersections.Length,
            intersections,
            forecast);
    }

    private static IReadOnlyList<HazardWeatherBriefSiteTypeBreakdown> ReadSiteTypeBreakdowns(JsonElement analytics)
    {
        if (analytics.ValueKind != JsonValueKind.Object
            || !analytics.TryGetProperty("site_type_breakdowns", out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return [];
        }
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > MaxSiteTypeBreakdowns)
        {
            throw new ArgumentException(
                $"analytics.site_type_breakdowns must be an array of at most {MaxSiteTypeBreakdowns} types.");
        }

        return value.EnumerateArray().Select((row, index) =>
        {
            if (row.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException($"analytics.site_type_breakdowns[{index}] must be an object.");
            }
            var siteType = ReadText(
                row, "site_type", 120, "site type", required: true,
                record: "analytics.site_type_breakdowns");
            var totalSites = ReadCount(row, "total_sites");
            var atRiskSites = ReadCount(row, "at_risk_sites");
            var totalIntersections = ReadCount(row, "total_intersections");
            var priorityOneSites = ReadCount(row, "p1_sites");
            var priorityTwoSites = ReadCount(row, "p2_sites");
            if (atRiskSites > totalSites
                || totalIntersections < atRiskSites
                || priorityOneSites > atRiskSites
                || priorityTwoSites > atRiskSites)
            {
                throw new ArgumentException(
                    $"analytics.site_type_breakdowns[{siteType}] counts are inconsistent.");
            }

            var topHazards = ReadHazardCounts(row, siteType, totalIntersections);
            return new HazardWeatherBriefSiteTypeBreakdown(
                siteType,
                totalSites,
                atRiskSites,
                totalIntersections,
                priorityOneSites,
                priorityTwoSites,
                topHazards);
        }).ToArray();
    }

    private static IReadOnlyList<HazardWeatherBriefHazardCount> ReadHazardCounts(
        JsonElement row,
        string siteType,
        int totalIntersections)
    {
        if (!row.TryGetProperty("top_hazards", out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return [];
        }
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > MaxHazardsPerSiteType)
        {
            throw new ArgumentException(
                $"analytics.site_type_breakdowns[{siteType}].top_hazards must contain at most {MaxHazardsPerSiteType} entries.");
        }
        var hazards = value.EnumerateArray().Select((hazard, index) =>
        {
            if (hazard.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException(
                    $"analytics.site_type_breakdowns[{siteType}].top_hazards[{index}] must be an object.");
            }
            var label = ReadText(
                hazard, "hazard", 200, "hazard label", required: true,
                record: $"analytics.site_type_breakdowns[{siteType}].top_hazards");
            var count = ReadCount(hazard, "count");
            if (count == 0 || count > totalIntersections)
            {
                throw new ArgumentException(
                    $"analytics.site_type_breakdowns[{siteType}].top_hazards[{index}].count is inconsistent.");
            }
            return new HazardWeatherBriefHazardCount(label, count);
        }).ToArray();
        if (hazards.Select(item => item.Hazard).Distinct(StringComparer.OrdinalIgnoreCase).Count() != hazards.Length)
        {
            throw new ArgumentException(
                $"analytics.site_type_breakdowns[{siteType}].top_hazards cannot contain duplicate labels.");
        }
        return hazards;
    }

    private static HazardWeatherBriefForecastReport? ParseForecast(
        string? forecastDate,
        JsonElement? forecastData,
        string? forecastStatus,
        string? forecastGeneratedAtUtc,
        JsonElement? forecastSites,
        int totalForecastSites)
    {
        var hasForecast = forecastDate is not null || HasJsonValue(forecastData) || forecastStatus is not null
            || forecastGeneratedAtUtc is not null || HasJsonValue(forecastSites) || totalForecastSites != 0;
        if (!hasForecast) return null;
        if (!HasJsonValue(forecastData) || !HasJsonValue(forecastSites))
        {
            throw new ArgumentException("forecast_date, forecast_data, and forecast_sites must be supplied together.");
        }
        var forecastDataElement = forecastData!.Value;
        var forecastSitesElement = forecastSites!.Value;
        if (totalForecastSites is < 0 or > MaxSites)
        {
            throw new ArgumentOutOfRangeException(nameof(totalForecastSites), $"total_forecast_sites must be between 0 and {MaxSites}.");
        }
        if (forecastSitesElement.ValueKind != JsonValueKind.Array
            || forecastSitesElement.GetRawText().Length > MaxForecastSiteCharacters
            || forecastSitesElement.GetArrayLength() > MaxForecastSites)
        {
            throw new ArgumentException(
                $"forecast_sites must be an array of at most {MaxForecastSites} sites and {MaxForecastSiteCharacters:N0} characters.");
        }

        var metrics = ForecastDayReportData.Parse(forecastDate, forecastDataElement);
        if (metrics.SiteCount != totalForecastSites)
        {
            throw new ArgumentException("total_forecast_sites must match forecast_data.site_count.");
        }
        var sourceSites = forecastSitesElement;
        if (sourceSites.GetArrayLength() > totalForecastSites
            || totalForecastSites > 0 && sourceSites.GetArrayLength() == 0)
        {
            throw new ArgumentException("forecast_sites must contain detail records within the total forecast-site count.");
        }

        var sites = sourceSites.EnumerateArray()
            .Select((row, index) => ReadForecastSite(row, index))
            .OrderBy(row => PriorityTier(row.Priority))
            .ThenByDescending(IsCriticalInfrastructure)
            .ThenBy(row => row.Site, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (sites.Select(site => site.SiteId).Distinct().Count() != sites.Length)
        {
            throw new ArgumentException("forecast_sites cannot contain duplicate site_id values.");
        }

        var status = forecastStatus?.Trim();
        if (status is not ("ok" or "partial" or "unavailable" or "no_locations" or "no_coordinates"))
        {
            throw new ArgumentException("forecast_status must be a supported outlook status.");
        }
        var generatedAt = Normalize(forecastGeneratedAtUtc ?? "");
        if (generatedAt.Length is 0 or > 80
            || !DateTimeOffset.TryParse(generatedAt, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsedGeneratedAt)
            || parsedGeneratedAt.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException("forecast_generated_at_utc must be a valid UTC timestamp of at most 80 characters.");
        }

        return new HazardWeatherBriefForecastReport(
            metrics.Date,
            status,
            generatedAt,
            metrics,
            totalForecastSites,
            sites.Length,
            totalForecastSites > sites.Length,
            sites);
    }

    private static HazardWeatherBriefForecastSite ReadForecastSite(JsonElement row, int index)
    {
        if (row.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException($"forecast_sites[{index}] must be an object.");
        }
        if (!row.TryGetProperty("site_id", out var idValue)
            || idValue.ValueKind != JsonValueKind.Number
            || !idValue.TryGetInt32(out var siteId)
            || siteId <= 0)
        {
            throw new ArgumentException($"forecast_sites[{index}].site_id must be a positive integer.");
        }

        var status = ReadText(row, "status", 32, "forecast status", required: true, record: "forecast_sites");
        if (status is not ("ok" or "missing_coordinates" or "invalid_coordinates" or "unavailable" or "no_periods"))
        {
            throw new ArgumentException($"forecast_sites[{index}].status is not supported.");
        }
        return new HazardWeatherBriefForecastSite(
            siteId,
            ReadText(row, "site", 150, "site name", required: true, record: "forecast_sites"),
            ReadText(row, "priority", 80, "priority", "Unknown", record: "forecast_sites"),
            ReadText(row, "district", 120, "district", "Unknown", record: "forecast_sites"),
            ReadText(row, "site_type", 120, "site_type", "Unknown", record: "forecast_sites"),
            status,
            ReadText(row, "expected_conditions", 500, "expected_conditions", record: "forecast_sites"));
    }

    private static HazardWeatherBriefSite ReadIntersection(JsonElement row, int index)
    {
        if (row.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException($"affected_sites[{index}] must be an object.");
        }

        return new HazardWeatherBriefSite(
            ReadText(row, "site", 150, "site name", required: true),
            ReadText(row, "priority", 80, "priority", "Unknown"),
            ReadText(row, "district", 120, "district", "Unknown"),
            ReadText(row, "site_type", 120, "site_type", "Unknown"),
            ReadText(row, "hazard", 200, "hazard", required: true),
            ReadText(row, "severity", 80, "severity", "Unknown"),
            ReadText(row, "effective", 80, "effective"),
            ReadText(row, "expires", 80, "expires"));
    }

    private static int ReadCount(JsonElement analytics, string key)
    {
        if (analytics.ValueKind != JsonValueKind.Object || !analytics.TryGetProperty(key, out var value)) return 0;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var count) || count is < 0 or > MaxSites)
        {
            throw new ArgumentException($"analytics.{key} must be an integer between 0 and {MaxSites}.");
        }
        return count;
    }

    private static IReadOnlyList<string> ReadStringArray(
        JsonElement source,
        string key,
        int maxItems,
        int maxLength,
        string label)
    {
        if (source.ValueKind != JsonValueKind.Object
            || !source.TryGetProperty(key, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return [];
        }
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > maxItems)
        {
            throw new ArgumentException($"{label} must be an array of at most {maxItems} values.");
        }

        return value.EnumerateArray().Select((item, index) =>
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                throw new ArgumentException($"{label}[{index}] must be a string.");
            }
            var text = Normalize(item.GetString() ?? "");
            if (string.IsNullOrWhiteSpace(text) || text.Length > maxLength)
            {
                throw new ArgumentException($"{label}[{index}] must contain 1 to {maxLength} characters.");
            }
            return text;
        }).ToArray();
    }

    private static bool ReadOptionalBoolean(JsonElement source, string key)
    {
        if (source.ValueKind != JsonValueKind.Object
            || !source.TryGetProperty(key, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return false;
        }
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ArgumentException($"analytics.{key} must be a boolean.");
        }
        return value.GetBoolean();
    }

    private static string ReadLabel(JsonElement analytics, string key, string fallback)
    {
        if (analytics.ValueKind != JsonValueKind.Object
            || !analytics.TryGetProperty(key, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return fallback;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"analytics.{key} must be a string.");
        }

        var label = Normalize(value.GetString() ?? "");
        if (label.Length > 100)
        {
            throw new ArgumentException($"analytics.{key} must be 100 characters or fewer.");
        }
        return string.IsNullOrWhiteSpace(label) ? fallback : label;
    }

    private static string SiteIdentity(HazardWeatherBriefSite site) =>
        $"{site.Site.Trim().ToUpperInvariant()}|{site.District.Trim().ToUpperInvariant()}|{site.SiteType.Trim().ToUpperInvariant()}";

    private static string ReadText(
        JsonElement row,
        string key,
        int maxLength,
        string label,
        string fallback = "",
        bool required = false,
        string record = "affected_sites")
    {
        if (!row.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            if (required) throw new ArgumentException($"{record} entries require a {label}.");
            return fallback;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"{record}.{key} must be a string.");
        }

        var text = Normalize(value.GetString() ?? "");
        if (text.Length > maxLength)
        {
            throw new ArgumentException($"{record}.{key} must be {maxLength} characters or fewer.");
        }
        if (required && string.IsNullOrWhiteSpace(text))
        {
            throw new ArgumentException($"{record} entries require a {label}.");
        }
        return string.IsNullOrWhiteSpace(text) ? fallback : text;
    }

    private static string Normalize(string value)
    {
        var characters = value.Select(character => char.IsControl(character) ? ' ' : character).ToArray();
        return string.Join(' ', new string(characters).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

    private static bool HasJsonValue(JsonElement? value) =>
        value is { ValueKind: not (JsonValueKind.Undefined or JsonValueKind.Null) };

    private static int PriorityTier(string priority)
    {
        var digit = priority.FirstOrDefault(char.IsDigit);
        return digit is >= '1' and <= '5' ? digit - '0' : 6;
    }

    private static bool IsCriticalInfrastructure(HazardWeatherBriefSite site)
    {
        var text = $"{site.SiteType} {site.Site}".ToUpperInvariant();
        return text.Contains("GENERAT", StringComparison.Ordinal)
            || text.Contains("POWER PLANT", StringComparison.Ordinal)
            || text.Contains("FIBER", StringComparison.Ordinal)
                && (text.Contains("CABINET", StringComparison.Ordinal) || text.Contains("HUT", StringComparison.Ordinal));
    }

    private static bool IsCriticalInfrastructure(HazardWeatherBriefForecastSite site)
    {
        var text = $"{site.SiteType} {site.Site}".ToUpperInvariant();
        return text.Contains("GENERAT", StringComparison.Ordinal)
            || text.Contains("POWER PLANT", StringComparison.Ordinal)
            || text.Contains("FIBER", StringComparison.Ordinal)
                && (text.Contains("CABINET", StringComparison.Ordinal) || text.Contains("HUT", StringComparison.Ordinal));
    }

    private static int SeverityRank(HazardWeatherBriefSite site)
    {
        var hazard = site.Hazard.ToUpperInvariant();
        var severity = site.Severity.ToUpperInvariant();
        if (hazard.Contains("PDS", StringComparison.Ordinal) || severity.Contains("PDS", StringComparison.Ordinal)) return 100;
        if (hazard.Contains("SPC: HIGH", StringComparison.Ordinal)) return 95;
        if (severity.Contains("WARNING", StringComparison.Ordinal)) return 90;
        if (severity.Contains("HIGH", StringComparison.Ordinal)) return 85;
        if (hazard.Contains("SPC: MDT", StringComparison.Ordinal)) return 80;
        if (severity.Contains("WATCH", StringComparison.Ordinal)) return 70;
        if (hazard.Contains("SPC: ENH", StringComparison.Ordinal)) return 65;
        if (severity.Contains("MEDIUM", StringComparison.Ordinal)) return 50;
        if (severity.Contains("ADVISORY", StringComparison.Ordinal)) return 40;
        if (hazard.Contains("SPC: SLGT", StringComparison.Ordinal)) return 35;
        if (hazard.Contains("SPC: MRGL", StringComparison.Ordinal)) return 25;
        return 0;
    }
}
