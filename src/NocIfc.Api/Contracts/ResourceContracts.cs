using System.Text.Json.Serialization;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Resources;

namespace NocIfc.Api.Contracts;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class EquipmentRequest
{
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("category")] public string? Category { get; init; }
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("status_description")] public string? StatusDescription { get; init; }
    [JsonPropertyName("location_kind")] public string? LocationKind { get; init; }
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }
    [JsonPropertyName("tech_id")] public int? TechId { get; init; }
    [JsonPropertyName("offsite_custodian")] public string? OffsiteCustodian { get; init; }
    [JsonPropertyName("is_permanent")] public bool? IsPermanent { get; init; }

    public EquipmentInput ToInput() =>
        new(Name, Category, Status, StatusDescription, LocationKind, SiteId, TechId, OffsiteCustodian, IsPermanent);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class PersonnelRequest
{
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("email")] public string? Email { get; init; }
    [JsonPropertyName("phone")] public string? Phone { get; init; }
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("site_kind")] public string? SiteKind { get; init; }
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }
    [JsonPropertyName("off_duty_until")] public DateTime? OffDutyUntil { get; init; }

    public PersonnelInput ToInput() => new(Name, Email, Phone, Status, SiteKind, SiteId, OffDutyUntil);
}

/// <summary>CSV text to add or update equipment or techs from; columns match the Admin CSV export.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class ResourceCsvImportRequest
{
    [JsonPropertyName("csv_text")] public string? CsvText { get; init; }
}

public sealed record ResourceImportResponse(
    [property: JsonPropertyName("imported_rows")] int ImportedRows,
    [property: JsonPropertyName("added")] int Added,
    [property: JsonPropertyName("updated")] int Updated)
{
    public static ResourceImportResponse From(ResourceImportResult result) => new(result.ImportedRows, result.Added, result.Updated);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class EquipmentAssignmentRequest
{
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("status_description")] public string? StatusDescription { get; init; }
    [JsonPropertyName("location_kind")] public string? LocationKind { get; init; }
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }
    [JsonPropertyName("tech_id")] public int? TechId { get; init; }
    [JsonPropertyName("offsite_custodian")] public string? OffsiteCustodian { get; init; }

    public EquipmentAssignment ToInput() => new(Status, StatusDescription, LocationKind, SiteId, TechId, OffsiteCustodian);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class PersonnelAssignmentRequest
{
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("site_kind")] public string? SiteKind { get; init; }
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }
    [JsonPropertyName("off_duty_until")] public DateTime? OffDutyUntil { get; init; }

    public PersonnelAssignment ToInput() => new(Status, SiteKind, SiteId, OffDutyUntil);
}

/// <summary>A fiber site with its Resource Allocation status (DOWN, GOOD, or DEGRADED). No AIOps data.</summary>
/// <summary>
/// A fiber site. <c>status</c> is the more severe of <c>manual_status</c> (the operator's, GOOD when none) and
/// <c>equipment_status</c> (derived from the equipment there); <c>status_note</c> and the <c>status_updated_*</c> fields
/// describe the operator's last change.
/// </summary>
public sealed record ResourceSiteResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("lat")] double? Latitude,
    [property: JsonPropertyName("lon")] double? Longitude,
    [property: JsonPropertyName("loc_type")] string? LocationType,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("manual_status")] string ManualStatus,
    [property: JsonPropertyName("equipment_status")] string EquipmentStatus,
    [property: JsonPropertyName("status_note")] string? StatusNote,
    [property: JsonPropertyName("status_updated_at")] DateTime? StatusUpdatedAt,
    [property: JsonPropertyName("status_updated_by")] string? StatusUpdatedBy)
{
    public static ResourceSiteResponse From(ResourceSiteEntry site) => new(site.Id, site.Name, site.Latitude, site.Longitude,
        site.LocationType, site.Status, site.ManualStatus, site.EquipmentStatus, site.Note, site.UpdatedAt, site.UpdatedBy);
}

public sealed record ReadinessScoreResponse(
    [property: JsonPropertyName("points")] double Points,
    [property: JsonPropertyName("total")] int Total,
    [property: JsonPropertyName("percent")] int? Percent)
{
    public static ReadinessScoreResponse From(ReadinessScore score) => new(score.Points, score.Total, score.Percent);
}

/// <summary>The board's readiness: two pooled groups and the four categories they pool.</summary>
public sealed record ResourceReadinessResponse(
    [property: JsonPropertyName("deployable")] ReadinessScoreResponse Deployable,
    [property: JsonPropertyName("site")] ReadinessScoreResponse Site,
    [property: JsonPropertyName("equipment")] ReadinessScoreResponse Equipment,
    [property: JsonPropertyName("personnel")] ReadinessScoreResponse Personnel,
    [property: JsonPropertyName("sites")] ReadinessScoreResponse Sites,
    [property: JsonPropertyName("installed")] ReadinessScoreResponse Installed)
{
    public static ResourceReadinessResponse From(ResourceReadiness readiness) => new(
        ReadinessScoreResponse.From(readiness.Deployable), ReadinessScoreResponse.From(readiness.Site),
        ReadinessScoreResponse.From(readiness.Equipment), ReadinessScoreResponse.From(readiness.Personnel),
        ReadinessScoreResponse.From(readiness.Sites), ReadinessScoreResponse.From(readiness.Installed));
}

/// <summary><see cref="ResourceRules"/> as served to the UI, which validates and explains with these instead of its own copy.</summary>
public sealed record ResourceRulesResponse(
    [property: JsonPropertyName("site_statuses")] IReadOnlyList<string> SiteStatuses,
    [property: JsonPropertyName("status_locations")] IReadOnlyDictionary<string, IReadOnlyList<string>> StatusLocations,
    [property: JsonPropertyName("install_statuses")] IReadOnlyList<string> InstallStatuses,
    [property: JsonPropertyName("movable_scores")] IReadOnlyDictionary<string, double> MovableScores,
    [property: JsonPropertyName("install_scores")] IReadOnlyDictionary<string, double> InstallScores,
    [property: JsonPropertyName("personnel_scores")] IReadOnlyDictionary<string, double> PersonnelScores,
    [property: JsonPropertyName("site_scores")] IReadOnlyDictionary<string, double> SiteScores,
    [property: JsonPropertyName("degrading_movable_statuses")] IReadOnlyList<string> DegradingMovableStatuses,
    [property: JsonPropertyName("degrading_install_statuses")] IReadOnlyList<string> DegradingInstallStatuses,
    [property: JsonPropertyName("max_site_note_length")] int MaxSiteNoteLength)
{
    public static ResourceRulesResponse Current { get; } = new(
        ResourceRules.SiteStatuses, ResourceRules.StatusLocations, ResourceRules.InstallStatuses, ResourceRules.MovableScores,
        ResourceRules.InstallScores, ResourceRules.PersonnelScores, ResourceRules.SiteScores,
        ResourceRules.DegradingMovableStatuses, ResourceRules.DegradingInstallStatuses, ResourceCommands.MaxSiteNoteLength);
}

public sealed record EquipmentCategoryResponse(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("sort_order")] int SortOrder,
    [property: JsonPropertyName("item_count")] int ItemCount)
{
    public static EquipmentCategoryResponse From(EquipmentCategoryEntry entry) => new(entry.Key, entry.Label, entry.SortOrder, entry.ItemCount);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class EquipmentCategoryRequest
{
    [JsonPropertyName("label")] public string? Label { get; init; }
}

public sealed record ReadinessBriefResponse(
    [property: JsonPropertyName("content")] string? Content,
    [property: JsonPropertyName("generated_at")] DateTime? GeneratedAt)
{
    public static ReadinessBriefResponse From(ReadinessBrief brief) => new(brief.Content, brief.GeneratedAt);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class ResourceSiteStatusRequest
{
    [JsonPropertyName("status")] public string? Status { get; init; }
    /// <summary>Optional operator comment, such as why a site with ready equipment is degraded.</summary>
    [JsonPropertyName("note")] public string? Note { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class HomeBaseRequest
{
    /// <summary>A monitored site ID, or null to fall back to LR Campus.</summary>
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }
}

/// <summary>The home base that the CAMPUS location kind stands for.</summary>
public sealed record HomeBaseResponse(
    [property: JsonPropertyName("site_id")] int? SiteId,
    [property: JsonPropertyName("name")] string Name)
{
    public static HomeBaseResponse From(HomeBase homeBase) => new(homeBase.SiteId, homeBase.Name);
}

/// <summary>
/// Where an equipment item is now. For a TECH location, <c>site_kind</c>/<c>site_id</c>/<c>site_name</c>
/// are the tech's current site, resolved at read time. CAMPUS resolves to the configured home base.
/// </summary>
public sealed record EquipmentLocationResponse(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("site_kind")] string? SiteKind,
    [property: JsonPropertyName("site_id")] int? SiteId,
    [property: JsonPropertyName("site_name")] string? SiteName,
    [property: JsonPropertyName("tech_id")] int? TechId,
    [property: JsonPropertyName("tech_name")] string? TechName,
    [property: JsonPropertyName("offsite_custodian")] string? OffsiteCustodian);

public sealed record EquipmentResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("status_description")] string StatusDescription,
    [property: JsonPropertyName("is_permanent")] bool IsPermanent,
    [property: JsonPropertyName("location")] EquipmentLocationResponse Location,
    [property: JsonPropertyName("created_at")] DateTime CreatedAt,
    [property: JsonPropertyName("updated_at")] DateTime UpdatedAt,
    [property: JsonPropertyName("updated_by")] string? UpdatedBy)
{
    public static EquipmentResponse From(EquipmentEntry entry, HomeBase home) => new(
        entry.Id, entry.Name, entry.Category, entry.Status, entry.StatusDescription, entry.IsPermanent,
        ResolveLocation(entry, home), entry.CreatedAt, entry.UpdatedAt, entry.UpdatedBy);

    private static EquipmentLocationResponse ResolveLocation(EquipmentEntry entry, HomeBase home)
    {
        switch (entry.LocationKind)
        {
            case ResourceCommands.Site:
                var site = entry.SiteName ?? $"Site {entry.SiteId}";
                return new(entry.LocationKind, entry.IsPermanent ? $"{site} (permanently installed)" : site,
                    ResourceCommands.Site, entry.SiteId, entry.SiteName, null, null, null);
            case ResourceCommands.Tech:
                var (kind, siteId, siteName) = ResolveSite(entry.TechSiteKind, entry.TechSiteId, entry.TechSiteName, home);
                return new(entry.LocationKind, $"With {entry.TechName} ({siteName})", kind, siteId, siteName,
                    entry.TechId, entry.TechName, null);
            case ResourceCommands.Offsite:
                return new(entry.LocationKind, $"Offsite: {entry.OffsiteCustodian}", null, null, null, null, null, entry.OffsiteCustodian);
            default:
                return new(entry.LocationKind, home.Name, ResourceCommands.Campus, home.SiteId, home.Name, null, null, null);
        }
    }

    /// <summary>CAMPUS resolves to the home base, SITE to that site, and REMOTE to the non-facility Remote label.</summary>
    internal static (string Kind, int? SiteId, string SiteName) ResolveSite(string? kind, int? siteId, string? siteName, HomeBase home) =>
        kind switch
        {
            ResourceCommands.Site => (ResourceCommands.Site, siteId, siteName ?? $"Site {siteId}"),
            ResourceCommands.Remote => (ResourceCommands.Remote, null, "Remote"),
            _ => (ResourceCommands.Campus, home.SiteId, home.Name),
        };
}

public sealed record PersonnelResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("email")] string? Email,
    [property: JsonPropertyName("phone")] string? Phone,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("site_kind")] string SiteKind,
    [property: JsonPropertyName("site_id")] int? SiteId,
    [property: JsonPropertyName("site_name")] string SiteName,
    [property: JsonPropertyName("created_at")] DateTime CreatedAt,
    [property: JsonPropertyName("updated_at")] DateTime UpdatedAt,
    [property: JsonPropertyName("updated_by")] string? UpdatedBy,
    [property: JsonPropertyName("off_duty_until")] DateTime? OffDutyUntil = null)
{
    /// <remarks>CAMPUS resolves to the home base; REMOTE resolves to the display label Remote and has no site ID.</remarks>
    public static PersonnelResponse From(PersonnelEntry entry, HomeBase home)
    {
        var (kind, siteId, siteName) = EquipmentResponse.ResolveSite(entry.SiteKind, entry.SiteId, entry.SiteName, home);
        DateTime? offDutyUntil = entry.OffDutyUntilUtc is { } utc
            ? DateTime.SpecifyKind(
                TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), SchedulerScheduleClock.CentralTimeZone),
                DateTimeKind.Unspecified)
            : null;
        return new(entry.Id, entry.Name, entry.Email, entry.Phone, entry.Status, kind, siteId, siteName,
            entry.CreatedAt, entry.UpdatedAt, entry.UpdatedBy, offDutyUntil);
    }
}
