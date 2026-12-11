using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

/// <summary>Planned/ongoing/completed state of a provider maintenance notice, or null for an incident.</summary>
public enum CloudMaintenanceStatus { Planned, InProgress, Completed }

/// <summary>
/// Recognizes provider maintenance notices and reads their window. Covers the formats the status feeds use:
/// Statuspage "THIS IS A SCHEDULED EVENT Jan 14 , 2027 , 21:00 UTC - Jan 15 , 2027 , 01:00 UTC" (year and end date
/// optional), "From 2027-01-14 21:00 UTC to 2027-01-15 01:00 UTC", and Webex "Start: Friday, December 11, 2026,
/// 19:00 UTC Complete: …". An unreadable window leaves the notice as maintenance with no window.
/// </summary>
public static partial class CloudMaintenanceNotice
{
    private static readonly Dictionary<string, int> ZoneOffsetHours = new(StringComparer.OrdinalIgnoreCase)
    {
        ["UTC"] = 0, ["GMT"] = 0, ["Z"] = 0,
        ["EST"] = -5, ["EDT"] = -4, ["CST"] = -6, ["CDT"] = -5,
        ["MST"] = -7, ["MDT"] = -6, ["PST"] = -8, ["PDT"] = -7,
    };

    public static (bool IsMaintenance, DateTime? StartUtc, DateTime? EndUtc) Parse(string? title, string? description, DateTime nowUtc)
    {
        var text = $"{title} {description}";
        var window = IsoWindow(text) ?? BetweenWindow(text) ?? WebexWindow(text) ?? StatuspageWindow(text, nowUtc);
        var isMaintenance = window is not null || MaintenanceWords().IsMatch(text);
        return (isMaintenance, window?.Start, window?.End);
    }

    /// <summary>Status at <paramref name="nowUtc"/>; null when the entry is an incident.</summary>
    public static CloudMaintenanceStatus? Status(CloudOutageEntry entry, DateTime nowUtc)
    {
        if (!entry.IsMaintenance) return null;
        if (entry.IsResolved == true || entry.WindowEnd < nowUtc) return CloudMaintenanceStatus.Completed;
        if (entry.WindowStart <= nowUtc) return CloudMaintenanceStatus.InProgress;
        if (entry.WindowStart is null && InProgressWords().IsMatch($"{entry.Title} {entry.Description}")) return CloudMaintenanceStatus.InProgress;
        return CloudMaintenanceStatus.Planned;
    }

    private static (DateTime Start, DateTime End)? IsoWindow(string text)
    {
        var match = IsoPattern().Match(text);
        if (!match.Success) return null;
        var zone = match.Groups["zone"].Success ? match.Groups["zone"].Value : "UTC";
        if (!TryDate($"{match.Groups["d1"].Value} {match.Groups["t1"].Value}", "yyyy-MM-dd H:mm", zone, out var start)
            || !TryDate($"{match.Groups["d2"].Value} {match.Groups["t2"].Value}", "yyyy-MM-dd H:mm", zone, out var end)) return null;
        return Ordered(start, end);
    }

    // Cloudflare: "on 2026-12-16 between 08:00 and 12:00 UTC" (end past midnight is the next day).
    private static (DateTime Start, DateTime End)? BetweenWindow(string text)
    {
        var match = BetweenPattern().Match(text);
        if (!match.Success) return null;
        var date = match.Groups["d"].Value;
        var zone = match.Groups["zone"].Value;
        if (!TryDate($"{date} {match.Groups["t1"].Value}", "yyyy-MM-dd H:mm", zone, out var start)
            || !TryDate($"{date} {match.Groups["t2"].Value}", "yyyy-MM-dd H:mm", zone, out var end)) return null;
        return Ordered(start, end < start ? end.AddDays(1) : end);
    }

    private static (DateTime Start, DateTime End)? WebexWindow(string text)
    {
        var match = WebexPattern().Match(text);
        if (!match.Success) return null;
        if (!TryDate($"{match.Groups["d1"].Value} {match.Groups["t1"].Value}", "MMMM d, yyyy H:mm", match.Groups["z1"].Value, out var start)
            || !TryDate($"{match.Groups["d2"].Value} {match.Groups["t2"].Value}", "MMMM d, yyyy H:mm", match.Groups["z2"].Value, out var end)) return null;
        return Ordered(start, end);
    }

    private static (DateTime Start, DateTime End)? StatuspageWindow(string text, DateTime nowUtc)
    {
        var match = StatuspagePattern().Match(text);
        if (!match.Success) return null;
        var zone = match.Groups["z2"].Value;
        var startZone = match.Groups["z1"].Success ? match.Groups["z1"].Value : zone;
        var startYear = match.Groups["y1"].Success ? int.Parse(match.Groups["y1"].Value, CultureInfo.InvariantCulture) : nowUtc.Year;
        if (!TryDate($"{match.Groups["m1"].Value} {match.Groups["d1"].Value} {startYear} {match.Groups["t1"].Value}", "MMM d yyyy H:mm", startZone, out var start)) return null;
        // A notice without a year that reads as long past is for next year (posted in December for January).
        if (!match.Groups["y1"].Success && start < nowUtc.AddDays(-180)) start = start.AddYears(1);
        var endMonth = match.Groups["m2"].Success ? match.Groups["m2"].Value : match.Groups["m1"].Value;
        var endDay = match.Groups["d2"].Success ? match.Groups["d2"].Value : match.Groups["d1"].Value;
        var endYear = match.Groups["y2"].Success ? int.Parse(match.Groups["y2"].Value, CultureInfo.InvariantCulture) : start.Year;
        if (!TryDate($"{endMonth} {endDay} {endYear} {match.Groups["t2"].Value}", "MMM d yyyy H:mm", zone, out var end)) return null;
        // "22:00 - 02:00" ends the next day; "Dec 31 … - Jan 1 …" without years ends the next year.
        if (end < start && !match.Groups["y2"].Success) end = match.Groups["m2"].Success ? end.AddYears(1) : end.AddDays(1);
        return Ordered(start, end);
    }

    private static (DateTime, DateTime)? Ordered(DateTime start, DateTime end) => end >= start ? (start, end) : null;

    private static bool TryDate(string value, string format, string zone, out DateTime utc)
    {
        utc = default;
        if (!ZoneOffsetHours.TryGetValue(zone, out var offset)) return false;
        if (!DateTime.TryParseExact(value, format, CultureInfo.InvariantCulture, DateTimeStyles.None, out var local)) return false;
        utc = DateTime.SpecifyKind(local.AddHours(-offset), DateTimeKind.Unspecified);
        return true;
    }

    [GeneratedRegex(@"\b(maintenance|scheduled event|planned work)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MaintenanceWords();

    [GeneratedRegex(@"\b(in progress|currently undergoing)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InProgressWords();

    [GeneratedRegex(@"(?<d1>\d{4}-\d{2}-\d{2})[ T](?<t1>\d{1,2}:\d{2})\s*(?<zone>UTC|GMT|Z)?\s+to\s+(?<d2>\d{4}-\d{2}-\d{2})[ T](?<t2>\d{1,2}:\d{2})", RegexOptions.CultureInvariant)]
    private static partial Regex IsoPattern();

    [GeneratedRegex(@"\bon (?<d>\d{4}-\d{2}-\d{2}) between (?<t1>\d{1,2}:\d{2}) and (?<t2>\d{1,2}:\d{2})\s*(?<zone>[A-Z]{1,4})", RegexOptions.CultureInvariant)]
    private static partial Regex BetweenPattern();

    [GeneratedRegex(@"Start:\s*(?:[A-Za-z]+,\s*)?(?<d1>[A-Za-z]+ \d{1,2}, \d{4}),?\s*(?<t1>\d{1,2}:\d{2})\s*(?<z1>[A-Z]{1,4})\s*Complete:\s*(?:[A-Za-z]+,\s*)?(?<d2>[A-Za-z]+ \d{1,2}, \d{4}),?\s*(?<t2>\d{1,2}:\d{2})\s*(?<z2>[A-Z]{1,4})", RegexOptions.CultureInvariant)]
    private static partial Regex WebexPattern();

    [GeneratedRegex(@"SCHEDULED EVENT\s+(?<m1>[A-Z][a-z]{2})\s*(?<d1>\d{1,2})\s*,\s*(?:(?<y1>\d{4})\s*,\s*)?(?<t1>\d{1,2}:\d{2})\s*(?<z1>[A-Z]{3})?\s*-\s*(?:(?<m2>[A-Z][a-z]{2})\s*(?<d2>\d{1,2})\s*,\s*(?:(?<y2>\d{4})\s*,\s*)?)?(?<t2>\d{1,2}:\d{2})\s*(?<z2>[A-Z]{3})", RegexOptions.CultureInvariant)]
    private static partial Regex StatuspagePattern();
}
