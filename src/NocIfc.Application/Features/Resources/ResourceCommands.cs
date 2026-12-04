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
    string? OffsiteCustodian,
    bool? IsPermanent = null);

public sealed record PersonnelInput(string? Name, string? Contact, string? Status, string? SiteKind, int? SiteId);

/// <summary>An allocation change: status and location only. Name, category, and contact stay as recorded.</summary>
public sealed record EquipmentAssignment(
    string? Status, string? StatusDescription, string? LocationKind, int? SiteId, int? TechId, string? OffsiteCustodian);

public sealed record PersonnelAssignment(string? Status, string? SiteKind, int? SiteId);

/// <summary>
/// Resource Management use cases. Validation and the status/location rules live here (READY and
/// NOT_READY are allowed anywhere); deletes that strand equipment return it to CAMPUS in the store. The SQLite
/// CHECK constraints on <c>equipment</c> and <c>personnel</c> repeat them as a backstop. Callers
/// authorize first (reads need the page grant; record edits need Manage Resources; assignments need Allocate or Manage Resources).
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

    /// <summary>
    /// Changes where equipment is and its status. Permanent installation survives only while the item
    /// stays at the same site; moving it anywhere else clears the flag.
    /// </summary>
    // ponytail: loads the full list to find one row; add a by-id store read if the tables grow large.
    public async Task<EquipmentEntry> AssignEquipmentAsync(
        int id, EquipmentAssignment input, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var current = (await store.GetEquipmentAsync(cancellationToken)).FirstOrDefault(entry => entry.Id == id)
            ?? throw new KeyNotFoundException("Equipment not found.");
        var stays = current.IsPermanent && input.LocationKind?.Trim().ToUpperInvariant() == Site && input.SiteId == current.SiteId;
        return await UpdateEquipmentAsync(id, new EquipmentInput(current.Name, current.Category, input.Status, input.StatusDescription,
            input.LocationKind, input.SiteId, input.TechId, input.OffsiteCustodian, stays), actor, cancellationToken);
    }

    public async Task<PersonnelEntry> AssignPersonnelAsync(
        int id, PersonnelAssignment input, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var current = (await store.GetPersonnelAsync(cancellationToken)).FirstOrDefault(entry => entry.Id == id)
            ?? throw new KeyNotFoundException("Personnel record not found.");
        return await UpdatePersonnelAsync(id, new PersonnelInput(current.Name, current.Contact, input.Status, input.SiteKind, input.SiteId),
            actor, cancellationToken);
    }

    public Task<HomeBase> GetHomeBaseAsync(CancellationToken cancellationToken) => store.GetHomeBaseAsync(cancellationToken);

    /// <summary>Sets the home base to a monitored site, or back to LR Campus with <c>null</c>.</summary>
    public Task<HomeBase> SetHomeBaseAsync(int? siteId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (siteId is <= 0)
        {
            throw new ArgumentException("site_id must be a positive site ID or null.");
        }
        return store.SetHomeBaseAsync(siteId, actor, cancellationToken);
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
        var permanent = input.IsPermanent == true;

        if (permanent && kind != Site)
        {
            throw new ArgumentException("Permanently installed equipment must be at a SITE.");
        }
        // Permanently installed equipment is serviced where it stands.
        if (status == "MAINTENANCE" && kind is not (Campus or Offsite) && !permanent)
        {
            throw new ArgumentException("MAINTENANCE equipment must be at CAMPUS or OFFSITE, or permanently installed at its SITE.");
        }
        if (status == "DEPLOYED" && kind is not (Site or Tech))
        {
            throw new ArgumentException("DEPLOYED equipment must be at a SITE or with a TECH.");
        }
        return new EquipmentValue(name, category, status, description, kind, siteId, techId, custodian, permanent);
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
