using System.Text.Json.Serialization;
using NocIfc.Application.Features.Resources;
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

    public PersonnelInput ToInput() => new(Name, Email, Phone, Status, SiteKind, SiteId);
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

    public PersonnelAssignment ToInput() => new(Status, SiteKind, SiteId);
}

/// <summary>A fiber site with its Resource Allocation status (DOWN, GOOD, or DEGRADED). No AIOps data.</summary>
public sealed record ResourceSiteResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("lat")] double? Latitude,
    [property: JsonPropertyName("lon")] double? Longitude,
    [property: JsonPropertyName("loc_type")] string? LocationType,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("effective_status")] string EffectiveStatus,
    [property: JsonPropertyName("status_updated_at")] DateTime? StatusUpdatedAt,
    [property: JsonPropertyName("status_updated_by")] string? StatusUpdatedBy)
{
    public static ResourceSiteResponse From(ResourceSiteEntry site) => new(site.Id, site.Name, site.Latitude, site.Longitude,
        site.LocationType, site.Status, site.EffectiveStatus, site.UpdatedAt, site.UpdatedBy);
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

    /// <summary>A CAMPUS kind resolves to the home base (its site ID and name); a SITE kind to that site.</summary>
    internal static (string Kind, int? SiteId, string SiteName) ResolveSite(string? kind, int? siteId, string? siteName, HomeBase home) =>
        kind == ResourceCommands.Site
            ? (ResourceCommands.Site, siteId, siteName ?? $"Site {siteId}")
            : (ResourceCommands.Campus, home.SiteId, home.Name);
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
    [property: JsonPropertyName("updated_by")] string? UpdatedBy)
{
    /// <remarks>For a CAMPUS tech, <c>site_id</c> is the home-base site (null when it is LR Campus).</remarks>
    public static PersonnelResponse From(PersonnelEntry entry, HomeBase home)
    {
        var (kind, siteId, siteName) = EquipmentResponse.ResolveSite(entry.SiteKind, entry.SiteId, entry.SiteName, home);
        return new(entry.Id, entry.Name, entry.Email, entry.Phone, entry.Status, kind, siteId, siteName,
            entry.CreatedAt, entry.UpdatedAt, entry.UpdatedBy);
    }
}
