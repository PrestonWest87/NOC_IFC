using System.Text.Json.Serialization;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.AIOps;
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

/// <summary>
/// A fiber site (location type contains "fiber", any case) with its AIOps health for the allocation map;
/// Resource Allocation covers fiber sites only. <c>status</c> is <c>up</c> (no unresolved
/// issues), <c>ticketed</c> (every open alert has a field ticket sent), <c>needs_response</c> (an alert is flagged for field response), or <c>down</c>.
/// </summary>
public sealed record ResourceSiteResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("lat")] double? Latitude,
    [property: JsonPropertyName("lon")] double? Longitude,
    [property: JsonPropertyName("loc_type")] string? LocationType,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("alert_count")] int AlertCount,
    [property: JsonPropertyName("under_maintenance")] bool UnderMaintenance,
    [property: JsonPropertyName("priority")] string? Priority)
{
    /// <summary>
    /// Mirrors the AIOps Active Board map: alert counts come from active issues, falling back to mapped alerts.
    /// <paramref name="rootCauses"/> (the AIOps RCA analysis, keyed by site name) supplies the priority with its SLA,
    /// for example "P1 - CRITICAL (SLA: 15 Minutes)"; sites that are up carry none.
    /// </summary>
    public static IReadOnlyList<ResourceSiteResponse> From(
        AiopsBoardSnapshot board, IReadOnlyDictionary<string, AiopsRootCause>? rootCauses = null) => board.Locations
        .Where(location => !string.IsNullOrWhiteSpace(location.Name) && IsFiberSite(location.LocationType))
        .Select(location =>
        {
            var alerts = board.Alerts.Where(alert => alert.MappedLocation == location.Name).ToArray();
            var count = board.ActiveIssueCounts.TryGetValue(location.Name!, out var issues) ? issues : alerts.Length;
            var status = count == 0 ? "up"
                : alerts.Length > 0 && alerts.All(alert => alert.IsDispatched) ? "ticketed"
                : alerts.Any(alert => alert.NeedsDispatch) ? "needs_response"
                : "down";
            var priority = count > 0 && rootCauses?.TryGetValue(location.Name!, out var rootCause) == true ? rootCause!.Priority : null;
            return new ResourceSiteResponse(location.Id, location.Name!, location.Latitude, location.Longitude,
                location.LocationType, status, count, location.UnderMaintenance == true, priority);
        })
        .OrderBy(site => site.Name, StringComparer.OrdinalIgnoreCase)
        .ToArray();

    public static bool IsFiberSite(string? locationType) =>
        locationType?.Contains("fiber", StringComparison.OrdinalIgnoreCase) == true;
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
