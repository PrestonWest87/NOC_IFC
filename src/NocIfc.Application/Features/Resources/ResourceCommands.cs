using System.Globalization;
using NocIfc.Application.Abstractions.Resources;
using NocIfc.Application.Features.Settings;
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

public sealed record PersonnelInput(string? Name, string? Email, string? Phone, string? Status, string? SiteKind, int? SiteId);

/// <summary>Rows read from an import CSV, and how many of them created or updated a record.</summary>
public sealed record ResourceImportResult(int ImportedRows, int Added, int Updated);

/// <summary>An allocation change: status and location only. Name, category, and contact stay as recorded.</summary>
public sealed record EquipmentAssignment(
    string? Status, string? StatusDescription, string? LocationKind, int? SiteId, int? TechId, string? OffsiteCustodian);

public sealed record PersonnelAssignment(string? Status, string? SiteKind, int? SiteId);

/// <summary>
/// Resource Management use cases. Validation and the status/location rules live here (READY is
/// allowed anywhere); deletes that strand equipment return it to CAMPUS in the store. The SQLite
/// CHECK constraints on <c>equipment</c> and <c>personnel</c> repeat them as a backstop. Callers
/// authorize first (reads need the page grant; record edits need Manage Resources; assignments need Allocate or Manage Resources).
/// </summary>
public sealed class ResourceCommands(IResourceStore store)
{
    public const string Campus = "CAMPUS";
    public const string Site = "SITE";
    public const string Tech = "TECH";
    public const string Offsite = "OFFSITE";

    public static readonly IReadOnlyList<string> EquipmentStatuses = ["READY", "DEPLOYED", "MAINTENANCE", "FAILED", "UNAVAILABLE"];
    public static readonly IReadOnlyList<string> EquipmentLocationKinds = [Campus, Site, Tech, Offsite];
    public static readonly IReadOnlyList<string> PersonnelStatuses = ["AVAILABLE", "EN_ROUTE", "COMMITTED", "OFF_DUTY"];
    public static readonly IReadOnlyList<string> PersonnelSiteKinds = [Campus, Site];
    /// <summary>Resource Allocation site statuses: red, green, and yellow on the board. Set by hand, never from AIOps.</summary>
    public static readonly IReadOnlyList<string> SiteStatuses = ["DOWN", "GOOD", "DEGRADED"];

    private const int MaxDescriptionLength = 4000;
    private const int MaxImportRows = 1000;

    /// <summary>CSV columns, which match the Admin CSV export. <c>site</c> and <c>tech</c> are names; a blank or CAMPUS site is the home base.</summary>
    public static readonly IReadOnlyList<string> EquipmentCsvColumns =
        ["id", "name", "category", "status", "status_description", "location_kind", "site", "tech", "offsite_custodian", "is_permanent"];
    public static readonly IReadOnlyList<string> PersonnelCsvColumns = ["id", "name", "email", "phone", "status", "site"];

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
        return await UpdatePersonnelAsync(id, new PersonnelInput(current.Name, current.Email, current.Phone, input.Status, input.SiteKind, input.SiteId),
            actor, cancellationToken);
    }

    /// <summary>
    /// Adds or updates equipment from CSV (<see cref="EquipmentCsvColumns"/>); nothing is deleted. A row with an
    /// <c>id</c> updates that item; otherwise a unique name match (any case) updates it and no match adds one. Every row is
    /// validated and its site and tech resolved before anything is written.
    /// </summary>
    public async Task<ResourceImportResult> ImportEquipmentAsync(string csvText, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var sites = await store.GetSiteIdsByNameAsync(cancellationToken);
        var techs = (await store.GetPersonnelAsync(cancellationToken)).Select(tech => (tech.Id, tech.Name)).ToArray();
        var existing = (await store.GetEquipmentAsync(cancellationToken)).Select(item => (item.Id, item.Name)).ToArray();
        var types = (await store.GetEquipmentCategoriesAsync(cancellationToken)).Select(type => type.Key).ToHashSet(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Equipment", CsvColumns(EquipmentCsvColumns),
            ["name", "category", "status", "status_description"],
            row =>
            {
                var tech = Cell(row, "tech");
                var value = NormalizeEquipment(new EquipmentInput(Cell(row, "name"), Cell(row, "category"), Cell(row, "status"),
                    Cell(row, "status_description"), Cell(row, "location_kind"), SiteId(Cell(row, "site"), sites),
                    string.IsNullOrWhiteSpace(tech) ? null : UniqueId("tech", tech.Trim(), techs) ?? throw new ArgumentException($"Tech '{tech.Trim()}' does not exist."),
                    Cell(row, "offsite_custodian"), Flag(Cell(row, "is_permanent"))));
                if (!types.Contains(value.Category))
                {
                    throw new ArgumentException($"Equipment type {value.Category} does not exist; add it in Administration first.");
                }
                return (Id: ImportTarget(Cell(row, "id"), value.Name, existing, seen), Value: value);
            },
            MaxImportRows);
        foreach (var (id, value) in rows)
        {
            // shortcut: one transaction per row, so a write failing after validation (a concurrent delete) leaves earlier rows saved; add a batch store write if that matters.
            _ = id is { } target
                ? await store.UpdateEquipmentAsync(target, value, actor, cancellationToken) ?? throw new KeyNotFoundException("Equipment not found.")
                : await store.CreateEquipmentAsync(value, actor, cancellationToken);
        }
        return Counted(rows.Select(row => row.Id));
    }

    /// <summary>Adds or updates techs from CSV (<see cref="PersonnelCsvColumns"/>), matched like <see cref="ImportEquipmentAsync"/>.</summary>
    public async Task<ResourceImportResult> ImportPersonnelAsync(string csvText, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var sites = await store.GetSiteIdsByNameAsync(cancellationToken);
        var existing = (await store.GetPersonnelAsync(cancellationToken)).Select(tech => (tech.Id, tech.Name)).ToArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Personnel", CsvColumns(PersonnelCsvColumns), ["name", "status"],
            row =>
            {
                var siteId = SiteId(Cell(row, "site"), sites);
                var value = NormalizePersonnel(new PersonnelInput(Cell(row, "name"), Cell(row, "email"), Cell(row, "phone"),
                    Cell(row, "status"), siteId is null ? Campus : Site, siteId));
                return (Id: ImportTarget(Cell(row, "id"), value.Name, existing, seen), Value: value);
            },
            MaxImportRows);
        foreach (var (id, value) in rows)
        {
            _ = id is { } target
                ? await store.UpdatePersonnelAsync(target, value, actor, cancellationToken) ?? throw new KeyNotFoundException("Personnel record not found.")
                : await store.CreatePersonnelAsync(value, actor, cancellationToken);
        }
        return Counted(rows.Select(row => row.Id));
    }

    /// <summary>Fiber sites the user may see (administrators see all; others only their allowed site types).</summary>
    public async Task<IReadOnlyList<ResourceSiteEntry>> GetSitesAsync(AuthenticatedUser user, CancellationToken cancellationToken)
    {
        var sites = await store.GetFiberSitesAsync(cancellationToken);
        var equipment = await store.GetEquipmentAsync(cancellationToken);
        var withEffectiveStatus = sites.Select(site => site with
        {
            EffectiveStatus = ResourceReadiness.EffectiveSiteStatus(site, equipment),
        }).ToArray();
        return user.IsAdministrator
            ? withEffectiveStatus
            : withEffectiveStatus.Where(site => user.AllowedSiteTypes.Contains(site.LocationType, StringComparer.Ordinal)).ToArray();
    }

    /// <summary>Sets a visible fiber site's status; a site outside the user's scope is reported as not found.</summary>
    public async Task<ResourceSiteEntry> SetSiteStatusAsync(int siteId, string? status, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var value = OneOf("status", status, SiteStatuses);
        if ((await GetSitesAsync(actor, cancellationToken)).All(site => site.Id != siteId))
        {
            throw new KeyNotFoundException("Fiber site not found.");
        }
        var updated = await store.SetSiteStatusAsync(siteId, value, actor, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber site not found.");
        var equipment = await store.GetEquipmentAsync(cancellationToken);
        return updated with { EffectiveStatus = ResourceReadiness.EffectiveSiteStatus(updated, equipment) };
    }

    public Task<IReadOnlyList<EquipmentCategoryEntry>> GetEquipmentCategoriesAsync(CancellationToken cancellationToken) =>
        store.GetEquipmentCategoriesAsync(cancellationToken);

    /// <summary>Adds an equipment type. Its key is the label in upper case with every run of other characters as "_" (at most 32).</summary>
    public Task<EquipmentCategoryEntry> CreateEquipmentCategoryAsync(string? label, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var name = Required("label", label, 64);
        var key = CategoryKey(name);
        return store.CreateEquipmentCategoryAsync(key, name, actor, cancellationToken);
    }

    public async Task<EquipmentCategoryEntry> RenameEquipmentCategoryAsync(string key, string? label, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.RenameEquipmentCategoryAsync(key, Required("label", label, 64), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Equipment type not found.");

    public async Task DeleteEquipmentCategoryAsync(string key, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeleteEquipmentCategoryAsync(key, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Equipment type not found.");
        }
    }

    public static string CategoryKey(string label)
    {
        var key = System.Text.RegularExpressions.Regex.Replace(label.ToUpperInvariant(), "[^A-Z0-9]+", "_").Trim('_');
        key = key.Length > 32 ? key[..32].TrimEnd('_') : key;
        return key.Length > 0 ? key : throw new ArgumentException("label must contain a letter or digit.");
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
        // The type must exist in equipment_categories; the store checks that inside the write.
        var category = Required("category", input.Category, 32).ToUpperInvariant();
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
        // UNAVAILABLE is held by an outside custodian. FAILED (past recovery) may be anywhere.
        if (status == "UNAVAILABLE" && kind != Offsite)
        {
            throw new ArgumentException("UNAVAILABLE equipment must be OFFSITE with its custodian.");
        }
        return new EquipmentValue(name, category, status, description, kind, siteId, techId, custodian, permanent);
    }

    /// <summary>Validates personnel input. <c>site_id</c> is dropped unless the site kind is SITE.</summary>
    public static PersonnelValue NormalizePersonnel(PersonnelInput input)
    {
        var name = Required("name", input.Name, 128);
        var email = SiteContactRules.NormalizeOptional("email", input.Email);
        var phone = SiteContactRules.NormalizeOptional("phone", input.Phone);
        if (email is null && phone is null)
        {
            throw new ArgumentException("email or phone is required.");
        }
        var status = OneOf("status", input.Status, PersonnelStatuses);
        var kind = string.IsNullOrWhiteSpace(input.SiteKind)
            ? Campus
            : OneOf("site_kind", input.SiteKind, PersonnelSiteKinds);
        int? siteId = kind == Site ? PositiveId("site_id", input.SiteId, "a SITE location") : null;
        return new PersonnelValue(name, email, phone, status, kind, siteId);
    }

    private static Dictionary<string, string> CsvColumns(IReadOnlyList<string> columns) =>
        columns.ToDictionary(column => column, column => column, StringComparer.Ordinal);

    /// <summary>A cell's text, without the apostrophe the Admin export puts before a leading =, +, -, or @ (such as "+1 501…").</summary>
    private static string? Cell(IReadOnlyDictionary<string, string?> row, string column) =>
        row.TryGetValue(column, out var value) && value is { Length: > 1 } && value[0] == '\'' && "=+-@".Contains(value[1]) ? value[1..]
        : value;

    /// <summary>A blank or CAMPUS site is the home base (null); anything else must name a monitored site.</summary>
    private static int? SiteId(string? name, IReadOnlyDictionary<string, int> sites)
    {
        var trimmed = name?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Equals(Campus, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        return sites.TryGetValue(trimmed, out var id) ? id : throw new ArgumentException($"Site '{trimmed}' does not exist.");
    }

    private static int? UniqueId(string noun, string name, IReadOnlyList<(int Id, string Name)> records)
    {
        var matches = records.Where(record => record.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
        return matches.Length switch
        {
            0 => null,
            1 => matches[0].Id,
            _ => throw new ArgumentException($"More than one {noun} is named '{name}'; use the id column or rename one."),
        };
    }

    /// <summary>The record a CSV row updates (null adds one): its <c>id</c>, else a unique name match. Each record may appear once per file.</summary>
    private static int? ImportTarget(string? idText, string name, IReadOnlyList<(int Id, string Name)> existing, HashSet<string> seen)
    {
        int? id;
        if (string.IsNullOrWhiteSpace(idText))
        {
            id = UniqueId("record", name, existing);
        }
        else if (int.TryParse(idText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && existing.Any(record => record.Id == parsed))
        {
            id = parsed;
        }
        else
        {
            throw new ArgumentException($"id {idText.Trim()} does not match an existing record; leave it blank to add one.");
        }
        if (!seen.Add(id?.ToString(CultureInfo.InvariantCulture) ?? $"new:{name}"))
        {
            throw new ArgumentException($"'{name}' appears more than once in the file.");
        }
        return id;
    }

    private static bool? Flag(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" => null,
        "true" or "yes" or "y" or "1" => true,
        "false" or "no" or "n" or "0" => false,
        _ => throw new ArgumentException("is_permanent must be true or false."),
    };

    private static ResourceImportResult Counted(IEnumerable<int?> targets)
    {
        var list = targets.ToArray();
        var updated = list.Count(id => id is not null);
        return new ResourceImportResult(list.Length, list.Length - updated, updated);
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
