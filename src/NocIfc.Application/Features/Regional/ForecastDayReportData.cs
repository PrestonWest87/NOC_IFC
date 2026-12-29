using System.Globalization;
using System.Text.Json;

namespace NocIfc.Application.Features.Regional;

public sealed record ForecastPriorityCount(string Priority, int Count);

public sealed record ForecastPriorityReportData(
    string Priority,
    int SiteCount,
    int CoordinateSiteCount,
    int ForecastedSiteCount,
    int PrecipitationSiteCount,
    double? AveragePeakPrecipitation);

public sealed record ForecastConditionReportData(
    string Label,
    int Count,
    IReadOnlyList<ForecastPriorityCount> ByPriority);

public sealed record ForecastCategoryReportData(
    string Category,
    int SiteCount,
    IReadOnlyList<ForecastPriorityCount> ByPriority);

public sealed record ForecastHazardPriorityReportData(
    string Priority,
    int ProbabilitySiteCount,
    double? MaximumProbability,
    int SignificantHatchSiteCount);

public sealed record ForecastHazardReportData(
    string Name,
    string Status,
    int ProbabilitySiteCount,
    double? MaximumProbability,
    int SignificantHatchSiteCount,
    IReadOnlyList<ForecastHazardPriorityReportData> ByPriority);

public sealed record ForecastSpcReportData(
    int DayIndex,
    string Status,
    string CategoricalStatus,
    int CoordinateSiteCount,
    IReadOnlyList<ForecastCategoryReportData> Categorical,
    IReadOnlyList<ForecastHazardReportData> Hazards);

public sealed record ForecastSiteTypeConditionReportData(string Label, int Count);

public sealed record ForecastSiteTypeCategoryReportData(string Category, int SiteCount);

public sealed record ForecastSiteTypeHazardReportData(
    string Name,
    string Status,
    int ProbabilitySiteCount,
    double? MaximumProbability,
    int SignificantHatchSiteCount);

public sealed record ForecastSiteTypeSpcReportData(
    int DayIndex,
    string Status,
    string CategoricalStatus,
    int CoordinateSiteCount,
    IReadOnlyList<ForecastSiteTypeCategoryReportData> Categorical,
    IReadOnlyList<ForecastSiteTypeHazardReportData> Hazards);

public sealed record ForecastSiteTypeReportData(
    string SiteType,
    int SiteCount,
    int CoordinateSiteCount,
    int ForecastedSiteCount,
    int PrecipitationSiteCount,
    double? AveragePeakPrecipitation,
    IReadOnlyList<ForecastSiteTypeConditionReportData> ConditionMentions,
    ForecastSiteTypeSpcReportData? Spc);

public sealed record ForecastDayReportData(
    DateOnly Date,
    int SiteCount,
    int ForecastedSiteCount,
    int PrecipitationSiteCount,
    double? AveragePeakPrecipitation,
    IReadOnlyList<ForecastPriorityReportData> PriorityBreakdown,
    IReadOnlyList<ForecastConditionReportData> ConditionMentions,
    ForecastSpcReportData? Spc,
    IReadOnlyList<ForecastSiteTypeReportData> SiteTypeBreakdowns)
{
    private const int MaxSites = 100_000;
    private const int MaxForecastDataCharacters = 50_000;
    private const int MaxSiteTypeBreakdowns = 20;
    private static readonly string[] Priorities = ["P1", "P2", "P3", "P4", "P5", "Other"];
    private static readonly HashSet<string> PrioritySet = new(Priorities, StringComparer.Ordinal);
    private static readonly HashSet<string> ConditionLabels = new(StringComparer.Ordinal)
    {
        "Storm mentions", "Rain/flood mentions", "Snow/ice mentions",
        "Wind mentions", "Heat/cold mentions", "Fire-weather mentions",
    };
    private static readonly HashSet<string> CategoryLabels = new(StringComparer.Ordinal)
    {
        "HIGH", "MDT", "ENH", "SLGT", "MRGL", "TSTM", "None",
    };
    private static readonly HashSet<string> HazardLabels = new(StringComparer.Ordinal)
    {
        "Tornado", "Hail", "Wind", "All severe",
    };
    private static readonly HashSet<string> StatusLabels = new(StringComparer.Ordinal)
    {
        "current", "empty", "stale", "partial", "unavailable",
    };

    public static ForecastDayReportData Parse(string? date, JsonElement? forecastData)
    {
        if (!DateOnly.TryParseExact(
                date?.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var forecastDate))
        {
            throw new ArgumentException("date must use YYYY-MM-DD format.");
        }
        if (forecastData is null || forecastData.Value.ValueKind != JsonValueKind.Object
            || forecastData.Value.GetRawText().Length > MaxForecastDataCharacters)
        {
            throw new ArgumentException($"forecast_data must be a JSON object of at most {MaxForecastDataCharacters:N0} characters.");
        }

        var root = forecastData.Value;
        var siteCount = Count(root, "site_count");
        var forecastedSiteCount = Count(root, "forecasted_site_count");
        var precipitationSiteCount = Count(root, "precipitation_site_count");
        if (forecastedSiteCount > siteCount || precipitationSiteCount > forecastedSiteCount)
        {
            throw new ArgumentException("Forecast site counts must be internally consistent.");
        }

        var priorityRows = ReadArray(root, "priority_breakdown", Priorities.Length)
            .Select(ReadPriority)
            .ToArray();
        RequirePriorities(priorityRows.Select(row => row.Priority));
        if (priorityRows.Sum(row => row.SiteCount) != siteCount
            || priorityRows.Sum(row => row.ForecastedSiteCount) != forecastedSiteCount
            || priorityRows.Sum(row => row.PrecipitationSiteCount) != precipitationSiteCount)
        {
            throw new ArgumentException("priority_breakdown totals must match the forecast site counts.");
        }
        var priorityByName = priorityRows.ToDictionary(row => row.Priority, StringComparer.Ordinal);

        var conditionRows = ReadArray(root, "condition_mentions", ConditionLabels.Count)
            .Select(row => ReadCondition(row, priorityByName))
            .ToArray();
        if (conditionRows.Select(row => row.Label).Distinct(StringComparer.Ordinal).Count() != conditionRows.Length)
        {
            throw new ArgumentException("condition_mentions cannot contain duplicate labels.");
        }

        var averagePrecipitation = OptionalPercent(root, "average_peak_precipitation");
        var spc = OptionalObject(root, "spc") is { } spcObject
            ? ReadSpc(spcObject, siteCount, priorityByName)
            : null;
        var siteTypeBreakdowns = OptionalArray(root, "site_type_breakdowns", MaxSiteTypeBreakdowns)
            .Select(row => ReadSiteTypeBreakdown(row, siteCount, forecastedSiteCount,
                PriorityRowsCoordinateTotal(priorityByName)))
            .ToArray();
        if (siteTypeBreakdowns.Select(row => row.SiteType).Distinct(StringComparer.Ordinal).Count() != siteTypeBreakdowns.Length
            || siteTypeBreakdowns.Sum(row => row.SiteCount) > siteCount
            || siteTypeBreakdowns.Sum(row => row.ForecastedSiteCount) > forecastedSiteCount
            || siteTypeBreakdowns.Sum(row => row.PrecipitationSiteCount) > precipitationSiteCount
            || siteTypeBreakdowns.Sum(row => row.CoordinateSiteCount) > PriorityRowsCoordinateTotal(priorityByName)
            || siteTypeBreakdowns.Any(row => (row.Spc is null) != (spc is null)
                || row.Spc is not null && row.Spc.DayIndex != spc!.DayIndex))
        {
            throw new ArgumentException("site_type_breakdowns must contain unique types, totals within all-site coverage, and SPC metrics for the selected day.");
        }

        return new ForecastDayReportData(
            forecastDate,
            siteCount,
            forecastedSiteCount,
            precipitationSiteCount,
            averagePrecipitation,
            priorityRows,
            conditionRows,
            spc,
            siteTypeBreakdowns);
    }

    private static ForecastSiteTypeReportData ReadSiteTypeBreakdown(
        JsonElement row,
        int totalSiteCount,
        int totalForecastedSiteCount,
        int totalCoordinateSiteCount)
    {
        RequireObject(row, "site_type_breakdowns entry");
        var siteType = SiteTypeText(row, "site_type");
        var siteCount = Count(row, "site_count");
        var coordinateSiteCount = Count(row, "coordinate_site_count");
        var forecastedSiteCount = Count(row, "forecasted_site_count");
        var precipitationSiteCount = Count(row, "precipitation_site_count");
        if (siteCount > totalSiteCount || coordinateSiteCount > siteCount
            || forecastedSiteCount > siteCount || forecastedSiteCount > totalForecastedSiteCount
            || precipitationSiteCount > forecastedSiteCount)
        {
            throw new ArgumentException($"site_type_breakdowns[{siteType}] counts are inconsistent.");
        }

        var conditions = ReadArray(row, "condition_mentions", ConditionLabels.Count)
            .Select(condition =>
            {
                RequireObject(condition, $"site_type_breakdowns[{siteType}].condition_mentions entry");
                var label = Text(condition, "label", ConditionLabels);
                var count = Count(condition, "count");
                if (count > forecastedSiteCount)
                {
                    throw new ArgumentException($"site_type_breakdowns[{siteType}].condition_mentions[{label}] exceeds forecast coverage.");
                }
                return new ForecastSiteTypeConditionReportData(label, count);
            })
            .ToArray();
        if (conditions.Select(condition => condition.Label).Distinct(StringComparer.Ordinal).Count() != conditions.Length)
        {
            throw new ArgumentException($"site_type_breakdowns[{siteType}] has duplicate condition labels.");
        }

        var spc = OptionalObject(row, "spc") is { } spcObject
            ? ReadSiteTypeSpc(spcObject, siteCount, coordinateSiteCount)
            : null;
        if (spc is not null && spc.CoordinateSiteCount > totalCoordinateSiteCount)
        {
            throw new ArgumentException($"site_type_breakdowns[{siteType}].spc exceeds all-site coordinate coverage.");
        }

        return new ForecastSiteTypeReportData(
            siteType,
            siteCount,
            coordinateSiteCount,
            forecastedSiteCount,
            precipitationSiteCount,
            OptionalPercent(row, "average_peak_precipitation"),
            conditions,
            spc);
    }

    private static ForecastSiteTypeSpcReportData ReadSiteTypeSpc(
        JsonElement spc,
        int siteCount,
        int expectedCoordinateSiteCount)
    {
        RequireObject(spc, "site_type_breakdowns.spc");
        var dayIndex = Count(spc, "day_index", 3);
        if (dayIndex is < 1 or > 3)
        {
            throw new ArgumentException("site_type_breakdowns.spc.day_index must be 1, 2, or 3.");
        }
        var status = Text(spc, "status", StatusLabels);
        var categoricalStatus = Text(spc, "categorical_status", StatusLabels);
        var coordinateSiteCount = Count(spc, "coordinate_site_count");
        if (coordinateSiteCount > siteCount || coordinateSiteCount != expectedCoordinateSiteCount)
        {
            throw new ArgumentException("site_type_breakdowns.spc.coordinate_site_count must match its site-type coverage.");
        }

        var categories = ReadArray(spc, "categorical", CategoryLabels.Count)
            .Select(category =>
            {
                RequireObject(category, "site_type_breakdowns.spc.categorical entry");
                var label = Text(category, "category", CategoryLabels);
                var count = Count(category, "site_count");
                if (count > coordinateSiteCount)
                {
                    throw new ArgumentException($"site_type_breakdowns.spc.categorical[{label}] exceeds coordinate coverage.");
                }
                return new ForecastSiteTypeCategoryReportData(label, count);
            })
            .ToArray();
        if (categories.Select(category => category.Category).Distinct(StringComparer.Ordinal).Count() != categories.Length)
        {
            throw new ArgumentException("site_type_breakdowns.spc.categorical cannot contain duplicate categories.");
        }
        if (categoricalStatus is "current" or "empty" or "stale"
            && categories.Sum(category => category.SiteCount) != coordinateSiteCount)
        {
            throw new ArgumentException("site_type_breakdowns.spc.categorical totals must match coordinate coverage.");
        }

        var hazards = ReadArray(spc, "hazards", 4)
            .Select(hazard =>
            {
                RequireObject(hazard, "site_type_breakdowns.spc.hazards entry");
                var name = Text(hazard, "name", HazardLabels);
                var hazardStatus = Text(hazard, "status", StatusLabels);
                var probabilitySiteCount = Count(hazard, "probability_site_count");
                var significantHatchSiteCount = Count(hazard, "significant_hatch_site_count");
                if (probabilitySiteCount > coordinateSiteCount || significantHatchSiteCount > coordinateSiteCount)
                {
                    throw new ArgumentException($"site_type_breakdowns.spc.hazards[{name}] exceeds coordinate coverage.");
                }
                return new ForecastSiteTypeHazardReportData(
                    name,
                    hazardStatus,
                    probabilitySiteCount,
                    OptionalPercent(hazard, "maximum_probability"),
                    significantHatchSiteCount);
            })
            .ToArray();
        if (hazards.Select(hazard => hazard.Name).Distinct(StringComparer.Ordinal).Count() != hazards.Length)
        {
            throw new ArgumentException("site_type_breakdowns.spc.hazards cannot contain duplicate names.");
        }

        var expectedHazards = dayIndex == 3
            ? new HashSet<string>(["All severe"], StringComparer.Ordinal)
            : new HashSet<string>(["Tornado", "Hail", "Wind"], StringComparer.Ordinal);
        if (!expectedHazards.SetEquals(hazards.Select(hazard => hazard.Name)))
        {
            throw new ArgumentException("site_type_breakdowns.spc.hazards do not match the selected SPC forecast day.");
        }

        return new ForecastSiteTypeSpcReportData(
            dayIndex, status, categoricalStatus, coordinateSiteCount, categories, hazards);
    }

    private static ForecastPriorityReportData ReadPriority(JsonElement row)
    {
        RequireObject(row, "priority_breakdown entry");
        var priority = Text(row, "priority", Priorities);
        var siteCount = Count(row, "site_count");
        var coordinateSiteCount = Count(row, "coordinate_site_count");
        var forecastedSiteCount = Count(row, "forecasted_site_count");
        var precipitationSiteCount = Count(row, "precipitation_site_count");
        if (coordinateSiteCount > siteCount || forecastedSiteCount > siteCount
            || precipitationSiteCount > forecastedSiteCount)
        {
            throw new ArgumentException($"priority_breakdown[{priority}] counts are inconsistent.");
        }
        return new ForecastPriorityReportData(
            priority,
            siteCount,
            coordinateSiteCount,
            forecastedSiteCount,
            precipitationSiteCount,
            OptionalPercent(row, "average_peak_precipitation"));
    }

    private static ForecastConditionReportData ReadCondition(
        JsonElement row,
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities)
    {
        RequireObject(row, "condition_mentions entry");
        var label = Text(row, "label", ConditionLabels);
        var count = Count(row, "count");
        var byPriority = ReadPriorityCounts(row, "by_priority", priority => priorities[priority].ForecastedSiteCount);
        if (byPriority.Sum(item => item.Count) != count)
        {
            throw new ArgumentException($"condition_mentions[{label}] totals must match by_priority.");
        }
        return new ForecastConditionReportData(label, count, byPriority);
    }

    private static ForecastSpcReportData ReadSpc(
        JsonElement spc,
        int siteCount,
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities)
    {
        RequireObject(spc, "spc");
        var dayIndex = Count(spc, "day_index", 3);
        if (dayIndex is < 1 or > 3)
        {
            throw new ArgumentException("spc.day_index must be 1, 2, or 3.");
        }
        var status = Text(spc, "status", StatusLabels);
        var categoricalStatus = Text(spc, "categorical_status", StatusLabels);
        var coordinateSiteCount = Count(spc, "coordinate_site_count");
        if (coordinateSiteCount > siteCount
            || PriorityRowsCoordinateTotal(priorities) != coordinateSiteCount)
        {
            throw new ArgumentException("spc.coordinate_site_count must match priority coordinate counts.");
        }

        var categorical = ReadArray(spc, "categorical", CategoryLabels.Count)
            .Select(row => ReadCategory(row, priorities))
            .ToArray();
        if (categorical.Select(row => row.Category).Distinct(StringComparer.Ordinal).Count() != categorical.Length)
        {
            throw new ArgumentException("spc.categorical cannot contain duplicate categories.");
        }
        if (categoricalStatus is "current" or "empty" or "stale"
            && categorical.Sum(row => row.SiteCount) != coordinateSiteCount)
        {
            throw new ArgumentException("spc.categorical totals must match the coordinate site count.");
        }

        var hazards = ReadArray(spc, "hazards", 4)
            .Select(row => ReadHazard(row, priorities))
            .ToArray();
        if (hazards.Select(row => row.Name).Distinct(StringComparer.Ordinal).Count() != hazards.Length)
        {
            throw new ArgumentException("spc.hazards cannot contain duplicate hazard names.");
        }

        var expectedHazards = dayIndex == 3
            ? new HashSet<string>(["All severe"], StringComparer.Ordinal)
            : new HashSet<string>(["Tornado", "Hail", "Wind"], StringComparer.Ordinal);
        if (!expectedHazards.SetEquals(hazards.Select(row => row.Name)))
        {
            throw new ArgumentException("spc.hazards do not match the selected SPC forecast day.");
        }
        return new ForecastSpcReportData(
            dayIndex, status, categoricalStatus, coordinateSiteCount, categorical, hazards);
    }

    private static ForecastCategoryReportData ReadCategory(
        JsonElement row,
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities)
    {
        RequireObject(row, "spc.categorical entry");
        var category = Text(row, "category", CategoryLabels);
        var count = Count(row, "site_count");
        var byPriority = ReadPriorityCounts(row, "by_priority", priority => priorities[priority].CoordinateSiteCount);
        if (byPriority.Sum(item => item.Count) != count)
        {
            throw new ArgumentException($"spc.categorical[{category}] totals must match by_priority.");
        }
        return new ForecastCategoryReportData(category, count, byPriority);
    }

    private static ForecastHazardReportData ReadHazard(
        JsonElement row,
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities)
    {
        RequireObject(row, "spc.hazards entry");
        var name = Text(row, "name", HazardLabels);
        var status = Text(row, "status", StatusLabels);
        var probabilitySiteCount = Count(row, "probability_site_count");
        var significantHatchSiteCount = Count(row, "significant_hatch_site_count");
        var byPriority = ReadArray(row, "by_priority", Priorities.Length)
            .Select(item => ReadHazardPriority(item, priorities))
            .ToArray();
        RequirePriorities(byPriority.Select(item => item.Priority));
        if (byPriority.Sum(item => item.ProbabilitySiteCount) != probabilitySiteCount
            || byPriority.Sum(item => item.SignificantHatchSiteCount) != significantHatchSiteCount)
        {
            throw new ArgumentException($"spc.hazards[{name}] totals must match by_priority.");
        }
        var maximumProbability = OptionalPercent(row, "maximum_probability");
        if (byPriority.Where(item => item.MaximumProbability.HasValue)
                .Select(item => item.MaximumProbability!.Value).DefaultIfEmpty().Max()
            > (maximumProbability ?? 0))
        {
            throw new ArgumentException($"spc.hazards[{name}].maximum_probability is inconsistent.");
        }
        return new ForecastHazardReportData(
            name, status, probabilitySiteCount, maximumProbability, significantHatchSiteCount, byPriority);
    }

    private static ForecastHazardPriorityReportData ReadHazardPriority(
        JsonElement row,
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities)
    {
        RequireObject(row, "spc.hazards.by_priority entry");
        var priority = Text(row, "priority", Priorities);
        var probabilitySiteCount = Count(row, "probability_site_count");
        var significantHatchSiteCount = Count(row, "significant_hatch_site_count");
        if (probabilitySiteCount > priorities[priority].CoordinateSiteCount
            || significantHatchSiteCount > priorities[priority].CoordinateSiteCount)
        {
            throw new ArgumentException($"spc.hazards.by_priority[{priority}] exceeds coordinate coverage.");
        }
        return new ForecastHazardPriorityReportData(
            priority,
            probabilitySiteCount,
            OptionalPercent(row, "maximum_probability"),
            significantHatchSiteCount);
    }

    private static IReadOnlyList<ForecastPriorityCount> ReadPriorityCounts(
        JsonElement parent,
        string key,
        Func<string, int> maximumForPriority)
    {
        var rows = ReadArray(parent, key, Priorities.Length)
            .Select(row =>
            {
                RequireObject(row, $"{key} entry");
                var priority = Text(row, "priority", Priorities);
                var count = Count(row, "count");
                if (count > maximumForPriority(priority))
                {
                    throw new ArgumentException($"{key}[{priority}].count exceeds its site coverage.");
                }
                return new ForecastPriorityCount(priority, count);
            })
            .ToArray();
        RequirePriorities(rows.Select(row => row.Priority));
        return rows;
    }

    private static int PriorityRowsCoordinateTotal(
        IReadOnlyDictionary<string, ForecastPriorityReportData> priorities) =>
        priorities.Values.Sum(row => row.CoordinateSiteCount);

    private static void RequirePriorities(IEnumerable<string> priorities)
    {
        var values = priorities.ToArray();
        if (values.Length != Priorities.Length
            || values.Distinct(StringComparer.Ordinal).Count() != Priorities.Length
            || !PrioritySet.SetEquals(values))
        {
            throw new ArgumentException("Priority data must contain exactly P1, P2, P3, P4, P5, and Other.");
        }
    }

    private static JsonElement[] ReadArray(JsonElement parent, string key, int maximumLength)
    {
        var value = Property(parent, key);
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > maximumLength)
        {
            throw new ArgumentException($"{key} must be an array of at most {maximumLength} entries.");
        }
        return value.EnumerateArray().ToArray();
    }

    private static JsonElement[] OptionalArray(JsonElement parent, string key, int maximumLength)
    {
        if (!parent.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return [];
        }
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > maximumLength)
        {
            throw new ArgumentException($"{key} must be an array of at most {maximumLength} entries.");
        }
        return value.EnumerateArray().ToArray();
    }

    private static JsonElement? OptionalObject(JsonElement parent, string key)
    {
        var value = Property(parent, key);
        if (value.ValueKind == JsonValueKind.Null) return null;
        RequireObject(value, key);
        return value;
    }

    private static string Text(JsonElement parent, string key, IEnumerable<string> allowed)
    {
        var value = Property(parent, key);
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"{key} must be a string.");
        }
        var text = value.GetString() ?? "";
        if (!allowed.Contains(text, StringComparer.Ordinal))
        {
            throw new ArgumentException($"{key} contains an unsupported value.");
        }
        return text;
    }

    private static string SiteTypeText(JsonElement parent, string key)
    {
        var value = Property(parent, key);
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"{key} must be a string.");
        }
        var text = value.GetString() ?? "";
        if (text.Length is 0 or > 120 || text != text.Trim() || text.Any(char.IsControl))
        {
            throw new ArgumentException($"{key} must be a trimmed label of 1–120 characters without control characters.");
        }
        return text;
    }

    private static int Count(JsonElement parent, string key, int maximum = MaxSites)
    {
        var value = Property(parent, key);
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var count)
            || count is < 0 || count > maximum)
        {
            throw new ArgumentException($"{key} must be an integer between 0 and {maximum}.");
        }
        return count;
    }

    private static double? OptionalPercent(JsonElement parent, string key) =>
        OptionalNumber(parent, key, 0, 100, "a number between 0 and 100");

    private static double? OptionalNumber(JsonElement parent, string key, double minimum, double maximum, string range)
    {
        var value = Property(parent, key);
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var number)
            || !double.IsFinite(number) || number < minimum || number > maximum)
        {
            throw new ArgumentException($"{key} must be null or {range}.");
        }
        return number;
    }

    private static JsonElement Property(JsonElement parent, string key) =>
        parent.TryGetProperty(key, out var value)
            ? value
            : throw new ArgumentException($"forecast_data.{key} is required.");

    private static void RequireObject(JsonElement value, string name)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException($"{name} must be a JSON object.");
        }
    }
}
