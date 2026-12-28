namespace NocIfc.Domain.Resources;

/// <summary>
/// One equipment item with its location resolved. For a <c>TECH</c> location, the Tech* fields
/// describe the holder and where the holder is now; the site is never copied onto the equipment.
/// </summary>
public sealed record EquipmentEntry(
    int Id,
    string Name,
    string Category,
    string Status,
    string StatusDescription,
    string LocationKind,
    int? SiteId,
    string? SiteName,
    int? TechId,
    string? TechName,
    string? TechSiteKind,
    int? TechSiteId,
    string? TechSiteName,
    string? OffsiteCustodian,
    bool IsPermanent,
    DateTime CreatedAt,
    DateTime UpdatedAt,
    string? UpdatedBy);

/// <summary>
/// Validated equipment fields; only the field matching <see cref="LocationKind"/> is set.
/// <see cref="IsPermanent"/> marks equipment permanently installed at its site (SITE only).
/// </summary>
public sealed record EquipmentValue(
    string Name,
    string Category,
    string Status,
    string StatusDescription,
    string LocationKind,
    int? SiteId,
    int? TechId,
    string? OffsiteCustodian,
    bool IsPermanent = false);

/// <summary>One field technician (a record, not a user account); a monitored-site name is joined when applicable.</summary>
public sealed record PersonnelEntry(
    int Id,
    string Name,
    string? Email,
    string? Phone,
    string Status,
    string SiteKind,
    int? SiteId,
    string? SiteName,
    DateTime CreatedAt,
    DateTime UpdatedAt,
    string? UpdatedBy,
    DateTime? OffDutyUntilUtc = null);

/// <summary>
/// Validated personnel fields; at least one of email and phone is set, <see cref="SiteId"/> is set only for a
/// <c>SITE</c> kind (null for <c>CAMPUS</c> or <c>REMOTE</c>), and <see cref="OffDutyUntilUtc"/> is set only for an expiring <c>OFF_DUTY</c> status.
/// </summary>
public sealed record PersonnelValue(
    string Name,
    string? Email,
    string? Phone,
    string Status,
    string SiteKind,
    int? SiteId,
    DateTime? OffDutyUntilUtc = null);

/// <summary>
/// A fiber site's Resource Allocation status: the more severe of the operator's status (<see cref="ManualStatus"/>, GOOD when
/// none was set) and the status its equipment implies (<see cref="EquipmentStatus"/>). Equipment never clears an operator's
/// status; only an operator does. <see cref="Note"/> is the operator's optional comment. Nothing here comes from AIOps.
/// </summary>
public sealed record ResourceSiteEntry(
    int Id,
    string Name,
    double? Latitude,
    double? Longitude,
    string? LocationType,
    string ManualStatus,
    string? Note,
    DateTime? UpdatedAt,
    string? UpdatedBy,
    string EquipmentStatus)
{
    public string Status => ResourceRules.Worst(ManualStatus, EquipmentStatus);
}

/// <summary>
/// Every Resource Allocation rule in one place: where each equipment status may be, what each status scores, and how
/// equipment affects its site. The API serves these tables (<c>GET /resources/rules</c>) so the UI never restates them,
/// the readiness brief's facts quote them, and the SQLite CHECK constraints repeat the status lists as a backstop.
/// </summary>
public static class ResourceRules
{
    /// <summary>Most severe first.</summary>
    public static readonly IReadOnlyList<string> SiteStatuses = ["DOWN", "DEGRADED", "GOOD"];
    public static readonly IReadOnlyList<string> EquipmentStatuses = ["READY", "DEPLOYED", "MAINTENANCE", "FAILED", "UNAVAILABLE"];
    public static readonly IReadOnlyList<string> PersonnelStatuses = ["AVAILABLE", "EN_ROUTE", "COMMITTED", "OFF_DUTY"];

    /// <summary>Where movable equipment in each status may be. UNAVAILABLE is held by an outside custodian.</summary>
    public static readonly IReadOnlyDictionary<string, IReadOnlyList<string>> StatusLocations = new Dictionary<string, IReadOnlyList<string>>
    {
        ["READY"] = ["CAMPUS", "SITE", "TECH", "OFFSITE"],
        ["DEPLOYED"] = ["SITE", "TECH"],
        ["MAINTENANCE"] = ["CAMPUS", "OFFSITE"],
        ["FAILED"] = ["CAMPUS", "SITE", "TECH", "OFFSITE"],
        ["UNAVAILABLE"] = ["OFFSITE"],
    };

    /// <summary>A permanent install stays at its SITE and is serviced there, so it may have any of these statuses.</summary>
    public static readonly IReadOnlyList<string> InstallStatuses = ["READY", "DEPLOYED", "MAINTENANCE", "FAILED"];

    /// <summary>Readiness points for movable equipment; a status not listed (UNAVAILABLE) is not counted.</summary>
    public static readonly IReadOnlyDictionary<string, double> MovableScores =
        new Dictionary<string, double> { ["READY"] = 1, ["DEPLOYED"] = 0, ["MAINTENANCE"] = 0, ["FAILED"] = 0 };
    /// <summary>Readiness points for a permanent install: only READY is available for use.</summary>
    public static readonly IReadOnlyDictionary<string, double> InstallScores =
        new Dictionary<string, double> { ["READY"] = 1, ["DEPLOYED"] = 0, ["MAINTENANCE"] = 0, ["FAILED"] = 0 };
    public static readonly IReadOnlyDictionary<string, double> PersonnelScores =
        new Dictionary<string, double> { ["AVAILABLE"] = 1, ["EN_ROUTE"] = 0.5, ["COMMITTED"] = 0, ["OFF_DUTY"] = 0 };
    public static readonly IReadOnlyDictionary<string, double> SiteScores =
        new Dictionary<string, double> { ["DOWN"] = 0, ["DEGRADED"] = 0.5, ["GOOD"] = 1 };

    /// <summary>Movable equipment statuses that degrade the site the item is at.</summary>
    public static readonly IReadOnlyList<string> DegradingMovableStatuses = ["FAILED"];
    /// <summary>Permanent install statuses that degrade their site: in use, in maintenance, or failed.</summary>
    public static readonly IReadOnlyList<string> DegradingInstallStatuses = ["DEPLOYED", "MAINTENANCE", "FAILED"];

    public static bool DegradesSite(EquipmentEntry item) =>
        (item.IsPermanent ? DegradingInstallStatuses : DegradingMovableStatuses).Contains(item.Status);

    /// <summary>DEGRADED when any equipment at the site degrades it, otherwise GOOD. Equipment never makes a site DOWN.</summary>
    public static string EquipmentStatus(int siteId, IEnumerable<EquipmentEntry> equipment) =>
        equipment.Any(item => EquipmentSiteId(item) == siteId && DegradesSite(item)) ? "DEGRADED" : "GOOD";

    /// <summary>The more severe of two site statuses.</summary>
    public static string Worst(string first, string second) =>
        SiteStatuses[Math.Min(Severity(first), Severity(second))];

    // An unknown status ranks as GOOD, the least severe.
    private static int Severity(string status) => SiteStatuses.Contains(status) ? SiteStatuses.ToList().IndexOf(status) : SiteStatuses.Count - 1;

    /// <summary>Whether equipment may have this status at this location kind.</summary>
    public static bool StatusAllowed(string status, string locationKind, bool permanent) => permanent
        ? locationKind == "SITE" && InstallStatuses.Contains(status)
        : StatusLocations.TryGetValue(status, out var kinds) && kinds.Contains(locationKind);

    /// <summary>The fiber site an item counts at: its own site, or the site of the tech carrying it.</summary>
    public static int? EquipmentSiteId(EquipmentEntry item) => item.LocationKind switch
    {
        "SITE" => item.SiteId,
        "TECH" when item.TechSiteKind == "SITE" => item.TechSiteId,
        _ => null,
    };
}

/// <summary>An equipment type: stable key (stored on equipment), display label, list order, and how many items use it.</summary>
public sealed record EquipmentCategoryEntry(string Key, string Label, int SortOrder, int ItemCount);

/// <summary>The latest saved readiness brief (Markdown) and when it was generated; both null before the first one.</summary>
public sealed record ReadinessBrief(string? Content, DateTime? GeneratedAt);

/// <summary>
/// The configured home base: the monitored site that the CAMPUS location kind stands for. When no
/// site is set, CAMPUS means LR Campus.
/// </summary>
public sealed record HomeBase(int? SiteId, string? SiteName)
{
    public const string DefaultName = "LR Campus";

    public string Name => SiteName ?? DefaultName;
}
