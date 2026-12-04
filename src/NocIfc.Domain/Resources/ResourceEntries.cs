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
    DateTime CreatedAt,
    DateTime UpdatedAt,
    string? UpdatedBy);

/// <summary>Validated equipment fields; only the field matching <see cref="LocationKind"/> is set.</summary>
public sealed record EquipmentValue(
    string Name,
    string Category,
    string Status,
    string StatusDescription,
    string LocationKind,
    int? SiteId,
    int? TechId,
    string? OffsiteCustodian);

/// <summary>One field technician (a record, not a user account) with the site name resolved.</summary>
public sealed record PersonnelEntry(
    int Id,
    string Name,
    string Contact,
    string Status,
    string SiteKind,
    int? SiteId,
    string? SiteName,
    DateTime CreatedAt,
    DateTime UpdatedAt,
    string? UpdatedBy);

/// <summary>Validated personnel fields; <see cref="SiteId"/> is set only for a <c>SITE</c> kind.</summary>
public sealed record PersonnelValue(string Name, string Contact, string Status, string SiteKind, int? SiteId);
