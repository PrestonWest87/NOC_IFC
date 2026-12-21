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

public sealed record HazardWeatherBriefReportData(
    int TotalSites,
    int AtRiskSites,
    string HighestRisk,
    int TotalIntersections,
    int IncludedAffectedSites,
    int IncludedPriorityOneSites,
    int IncludedCriticalInfrastructureSites,
    bool IsTruncated,
    IReadOnlyList<HazardWeatherBriefSite> Intersections)
{
    private const int MaxSites = 100_000;
    private const int MaxIntersections = 100;
    private const int MaxAnalyticsCharacters = 10_000;
    private const int MaxIntersectionCharacters = 50_000;

    public static HazardWeatherBriefReportData Parse(
        JsonElement? analytics,
        JsonElement? affectedSites,
        int totalIntersections)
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

        var intersections = sourceRows.EnumerateArray()
            .Select((row, index) => ReadIntersection(row, index))
            .OrderBy(row => PriorityTier(row.Priority))
            .ThenByDescending(IsCriticalInfrastructure)
            .ThenByDescending(SeverityRank)
            .ThenBy(row => row.Site, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Hazard, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var affectedSiteCount = intersections.Select(row => row.Site).Distinct(StringComparer.Ordinal).Count();
        if (affectedSiteCount > totalSites)
        {
            throw new ArgumentException("The supplied affected_sites cannot contain more unique sites than analytics.total_sites.");
        }

        return new HazardWeatherBriefReportData(
            totalSites,
            atRiskSites,
            ReadLabel(analyticsRoot, "highest_risk", "None"),
            totalIntersections,
            affectedSiteCount,
            intersections.Where(row => PriorityTier(row.Priority) == 1)
                .Select(row => row.Site).Distinct(StringComparer.Ordinal).Count(),
            intersections.Where(IsCriticalInfrastructure)
                .Select(row => row.Site).Distinct(StringComparer.Ordinal).Count(),
            totalIntersections > intersections.Length,
            intersections);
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

    private static string ReadText(
        JsonElement row,
        string key,
        int maxLength,
        string label,
        string fallback = "",
        bool required = false)
    {
        if (!row.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            if (required) throw new ArgumentException($"affected_sites entries require a {label}.");
            return fallback;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"affected_sites.{key} must be a string.");
        }

        var text = Normalize(value.GetString() ?? "");
        if (text.Length > maxLength)
        {
            throw new ArgumentException($"affected_sites.{key} must be {maxLength} characters or fewer.");
        }
        if (required && string.IsNullOrWhiteSpace(text))
        {
            throw new ArgumentException($"affected_sites entries require a {label}.");
        }
        return string.IsNullOrWhiteSpace(text) ? fallback : text;
    }

    private static string Normalize(string value)
    {
        var characters = value.Select(character => char.IsControl(character) ? ' ' : character).ToArray();
        return string.Join(' ', new string(characters).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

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
