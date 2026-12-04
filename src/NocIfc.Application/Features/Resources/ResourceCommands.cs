using NocIfc.Application.Abstractions.Resources;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Resources;

namespace NocIfc.Application.Features.Resources;

public sealed record EquipmentInput(
    string? Name,
    string? Category,
    string? Status,
    string? StatusDescription,
    string? LocationKind,
    int? SiteId,
    int? TechId,
    string? OffsiteCustodian);

public sealed record PersonnelInput(string? Name, string? Contact, string? Status, string? SiteKind, int? SiteId);

/// <summary>
/// Resource Management use cases. Validation and the status/location rules live here; the SQLite
/// CHECK constraints on <c>equipment</c> and <c>personnel</c> repeat them as a backstop. Callers
/// authorize first (reads need the page grant, writes need an administrator).
/// </summary>
public sealed class ResourceCommands(IResourceStore store)
{
    public const string Campus = "CAMPUS";
    public const string Site = "SITE";
    public const string Tech = "TECH";
    public const string Offsite = "OFFSITE";

    public static readonly IReadOnlyList<string> EquipmentCategories = ["MOBILE_GENERATOR", "STATIC_GENERATOR", "REPLACEMENT_EQUIPMENT"];
    public static readonly IReadOnlyList<string> EquipmentStatuses = ["READY", "NOT_READY", "DEPLOYED", "MAINTENANCE"];
    public static readonly IReadOnlyList<string> EquipmentLocationKinds = [Campus, Site, Tech, Offsite];
    public static readonly IReadOnlyList<string> PersonnelStatuses = ["AVAILABLE", "ON_SITE", "EN_ROUTE", "RETURNING", "OFF_DUTY"];
    public static readonly IReadOnlyList<string> PersonnelSiteKinds = [Campus, Site];

    private const int MaxDescriptionLength = 4000;

    public Task<IReadOnlyList<EquipmentEntry>> GetEquipmentAsync(CancellationToken cancellationToken) =>
        store.GetEquipmentAsync(cancellationToken);

    public Task<EquipmentEntry> CreateEquipmentAsync(EquipmentInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        store.CreateEquipmentAsync(NormalizeEquipment(input), actor, cancellationToken);

    public async Task<EquipmentEntry> UpdateEquipmentAsync(
        int id, EquipmentInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.UpdateEquipmentAsync(id, NormalizeEquipment(input), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Equipment not found.");

    public async Task DeleteEquipmentAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeleteEquipmentAsync(id, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Equipment not found.");
        }
    }

    public Task<IReadOnlyList<PersonnelEntry>> GetPersonnelAsync(CancellationToken cancellationToken) =>
        store.GetPersonnelAsync(cancellationToken);

    public Task<PersonnelEntry> CreatePersonnelAsync(PersonnelInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        store.CreatePersonnelAsync(NormalizePersonnel(input), actor, cancellationToken);

    public async Task<PersonnelEntry> UpdatePersonnelAsync(
        int id, PersonnelInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.UpdatePersonnelAsync(id, NormalizePersonnel(input), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Personnel record not found.");

    public async Task DeletePersonnelAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeletePersonnelAsync(id, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Personnel record not found.");
        }
    }

    /// <summary>Validates equipment input. Fields that do not belong to the chosen location kind are dropped.</summary>
    public static EquipmentValue NormalizeEquipment(EquipmentInput input)
    {
        var name = Required("name", input.Name, 128);
        var category = OneOf("category", input.Category, EquipmentCategories);
        var status = OneOf("status", input.Status, EquipmentStatuses);
        var description = Required("status_description", input.StatusDescription, MaxDescriptionLength);
        var kind = string.IsNullOrWhiteSpace(input.LocationKind)
            ? Campus
            : OneOf("location_kind", input.LocationKind, EquipmentLocationKinds);

        int? siteId = kind == Site ? PositiveId("site_id", input.SiteId, "a SITE location") : null;
        int? techId = kind == Tech ? PositiveId("tech_id", input.TechId, "a TECH location") : null;
        var custodian = kind == Offsite ? Required("offsite_custodian", input.OffsiteCustodian, 255) : null;

        if (status == "MAINTENANCE" && kind is not (Campus or Offsite))
        {
            throw new ArgumentException("MAINTENANCE equipment must be at CAMPUS or OFFSITE.");
        }
        if (status == "DEPLOYED" && kind is not (Site or Tech))
        {
            throw new ArgumentException("DEPLOYED equipment must be at a SITE or with a TECH.");
        }
        return new EquipmentValue(name, category, status, description, kind, siteId, techId, custodian);
    }

    /// <summary>Validates personnel input. <c>site_id</c> is dropped unless the site kind is SITE.</summary>
    public static PersonnelValue NormalizePersonnel(PersonnelInput input)
    {
        var name = Required("name", input.Name, 128);
        var contact = Required("contact", input.Contact, 255);
        var status = OneOf("status", input.Status, PersonnelStatuses);
        var kind = string.IsNullOrWhiteSpace(input.SiteKind)
            ? Campus
            : OneOf("site_kind", input.SiteKind, PersonnelSiteKinds);
        int? siteId = kind == Site ? PositiveId("site_id", input.SiteId, "a SITE location") : null;
        return new PersonnelValue(name, contact, status, kind, siteId);
    }

    private static string Required(string field, string? value, int maxLength)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException($"{field} is required.");
        }
        if (trimmed.Length > maxLength)
        {
            throw new ArgumentException($"{field} must be at most {maxLength} characters.");
        }
        return trimmed;
    }

    private static string OneOf(string field, string? value, IReadOnlyList<string> allowed)
    {
        var normalized = value?.Trim().ToUpperInvariant();
        return normalized is not null && allowed.Contains(normalized, StringComparer.Ordinal)
            ? normalized
            : throw new ArgumentException($"{field} must be one of: {string.Join(", ", allowed)}.");
    }

    private static int PositiveId(string field, int? value, string context) =>
        value is > 0 ? value.Value : throw new ArgumentException($"{field} is required for {context}.");
}
