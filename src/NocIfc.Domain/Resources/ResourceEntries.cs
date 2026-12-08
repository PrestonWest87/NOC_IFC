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

/// <summary>One field technician (a record, not a user account) with the site name resolved.</summary>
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
    string? UpdatedBy);

/// <summary>Validated personnel fields; at least one of email and phone is set, and <see cref="SiteId"/> only for a <c>SITE</c> kind.</summary>
public sealed record PersonnelValue(string Name, string? Email, string? Phone, string Status, string SiteKind, int? SiteId);

/// <summary>
/// A fiber site as Resource Allocation sees it: the shared site record plus Resource Allocation's own status
/// (DOWN, GOOD, or DEGRADED; GOOD until someone sets it). Nothing here comes from AIOps.
/// </summary>
public sealed record ResourceSiteEntry(
    int Id,
    string Name,
    double? Latitude,
    double? Longitude,
    string? LocationType,
    string Status,
    DateTime? UpdatedAt,
    string? UpdatedBy)
{
    public string EffectiveStatus { get; init; } = Status;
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
