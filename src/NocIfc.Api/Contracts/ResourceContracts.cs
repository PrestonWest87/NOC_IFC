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

    public EquipmentInput ToInput() =>
        new(Name, Category, Status, StatusDescription, LocationKind, SiteId, TechId, OffsiteCustodian);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class PersonnelRequest
{
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("contact")] public string? Contact { get; init; }
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("site_kind")] public string? SiteKind { get; init; }
    [JsonPropertyName("site_id")] public int? SiteId { get; init; }

    public PersonnelInput ToInput() => new(Name, Contact, Status, SiteKind, SiteId);
}

/// <summary>
/// Where an equipment item is now. For a TECH location, <c>site_kind</c>/<c>site_id</c>/<c>site_name</c>
/// are the tech's current site, resolved at read time.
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
    [property: JsonPropertyName("location")] EquipmentLocationResponse Location,
    [property: JsonPropertyName("created_at")] DateTime CreatedAt,
    [property: JsonPropertyName("updated_at")] DateTime UpdatedAt,
    [property: JsonPropertyName("updated_by")] string? UpdatedBy)
{
    public const string CampusName = "LR Campus";

    public static EquipmentResponse From(EquipmentEntry entry) => new(
        entry.Id, entry.Name, entry.Category, entry.Status, entry.StatusDescription,
        ResolveLocation(entry), entry.CreatedAt, entry.UpdatedAt, entry.UpdatedBy);

    private static EquipmentLocationResponse ResolveLocation(EquipmentEntry entry) => entry.LocationKind switch
    {
        ResourceCommands.Site => new(entry.LocationKind, entry.SiteName ?? $"Site {entry.SiteId}",
            ResourceCommands.Site, entry.SiteId, entry.SiteName, null, null, null),
        ResourceCommands.Tech => new(entry.LocationKind,
            $"With {entry.TechName} ({SiteLabel(entry.TechSiteKind, entry.TechSiteName, entry.TechSiteId)})",
            entry.TechSiteKind, entry.TechSiteId, entry.TechSiteKind == ResourceCommands.Campus ? CampusName : entry.TechSiteName,
            entry.TechId, entry.TechName, null),
        ResourceCommands.Offsite => new(entry.LocationKind, $"Offsite: {entry.OffsiteCustodian}",
            null, null, null, null, null, entry.OffsiteCustodian),
        _ => new(entry.LocationKind, CampusName, ResourceCommands.Campus, null, CampusName, null, null, null),
    };

    internal static string SiteLabel(string? kind, string? siteName, int? siteId) =>
        kind == ResourceCommands.Site ? siteName ?? $"Site {siteId}" : CampusName;
}

public sealed record PersonnelResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("contact")] string Contact,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("site_kind")] string SiteKind,
    [property: JsonPropertyName("site_id")] int? SiteId,
    [property: JsonPropertyName("site_name")] string SiteName,
    [property: JsonPropertyName("created_at")] DateTime CreatedAt,
    [property: JsonPropertyName("updated_at")] DateTime UpdatedAt,
    [property: JsonPropertyName("updated_by")] string? UpdatedBy)
{
    public static PersonnelResponse From(PersonnelEntry entry) => new(
        entry.Id, entry.Name, entry.Contact, entry.Status, entry.SiteKind, entry.SiteId,
        EquipmentResponse.SiteLabel(entry.SiteKind, entry.SiteName, entry.SiteId),
        entry.CreatedAt, entry.UpdatedAt, entry.UpdatedBy);
}
